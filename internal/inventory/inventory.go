// Package inventory checks and imports the hosts a user adds, and writes the
// script that prepares a target for scanning.
package inventory

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Limits on one import.
const (
	MaxImportBytes = 1 << 20
	maxRows        = 5000
	maxGroupName   = 64
)

// Row is one host read from an import, with what is wrong with it, if anything.
type Row struct {
	Line   int                 `json:"line,omitempty"`
	Host   store.InventoryHost `json:"host"`
	Groups []string            `json:"groups,omitempty"`
	Error  string              `json:"error,omitempty"`
}

var (
	nameRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9._-]{0,251}[A-Za-z0-9_])?\.?$`)
	userRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}\$?$`)
	// winUserRe also takes DOMAIN\name and name@domain.
	winUserRe = regexp.MustCompile(`^([\pL\pN._-]{1,64}\\)?[\pL\pN_][\pL\pN ._$-]{0,103}(@[A-Za-z0-9.-]{1,253})?$`)
	jumpRe    = regexp.MustCompile(`^[A-Za-z0-9_\[][A-Za-z0-9._@:\[\]-]{0,254}$`)
)

// Normalize trims a host's fields, fills in defaults and checks them.
func Normalize(h store.InventoryHost) (store.InventoryHost, error) {
	for _, p := range []*string{&h.Name, &h.Address, &h.User, &h.IdentityFile, &h.Jump, &h.Connect} {
		*p = strings.TrimSpace(*p)
	}
	if h.Address == "" {
		h.Address = h.Name
	}
	if h.Name == "" {
		h.Name = h.Address
	}
	h.Address = strings.TrimSuffix(strings.TrimPrefix(h.Address, "["), "]")
	h.Connect = strings.ToLower(h.Connect)
	if h.Connect == "ssh" {
		h.Connect = ""
	}
	users := userRe
	if h.Connect != "" {
		if h.Connect != transport.WinRM && h.Connect != transport.WinRMHTTP {
			return h, errors.New("connect must be ssh, winrm or winrm-http")
		}
		users = winUserRe
		if h.Port == 0 {
			h.Port = transport.WinRMPort(h.Connect)
		}
	}
	if h.Port == 0 {
		h.Port = 22
	}
	switch {
	case !nameRe.MatchString(h.Name):
		return h, errors.New("name may use letters, numbers, dots, dashes and underscores")
	case strings.EqualFold(h.Name, transport.LocalName):
		return h, errors.New("that name is kept for the computer Driftkey runs on; choose another")
	case net.ParseIP(h.Address) == nil && !hostnameRe.MatchString(h.Address):
		return h, errors.New("address is not a hostname or IP address")
	case h.Connect != "" && (h.User == "" || h.IdentityFile == ""):
		return h, errors.New("WinRM needs a user name and a password file")
	case h.Connect != "" && h.Jump != "":
		return h, errors.New("WinRM cannot go through a jump host")
	case h.User != "" && !users.MatchString(h.User):
		return h, errors.New("user name has characters that are not allowed")
	case h.Port < 1 || h.Port > 65535:
		return h, errors.New("port must be between 1 and 65535")
	case strings.HasSuffix(h.IdentityFile, ".pub"):
		return h, errors.New("key is the public half; give the private key file")
	case h.IdentityFile != "" && !validKeyPath(h.IdentityFile):
		return h, errors.New("the key or password file must be a full path or start with ~/")
	}
	if h.Jump != "" {
		var hops []string
		for _, hop := range strings.Split(h.Jump, ",") {
			hop = strings.TrimSpace(hop)
			if !jumpRe.MatchString(hop) || hop == h.Name {
				return h, errors.New("jump must be host names or user@host[:port], and not the host itself")
			}
			hops = append(hops, hop)
		}
		h.Jump = strings.Join(hops, ",")
	}
	return h, nil
}

func validKeyPath(p string) bool {
	if len(p) > 1024 || strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return false
	}
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~/")
}

// Parse reads an import: a CSV or plain list of hosts, or an Ansible
// inventory in INI or YAML form. Every host found comes back as a row; rows
// with an Error are not to be saved.
func Parse(data []byte) ([]Row, error) {
	if len(data) > MaxImportBytes {
		return nil, errors.New("the list is too large")
	}
	text := strings.ReplaceAll(strings.TrimPrefix(string(data), "\xef\xbb\xbf"), "\r\n", "\n")
	var rows []Row
	var err error
	switch detect(text) {
	case "yaml":
		rows, err = parseAnsibleYAML(text)
	case "ini":
		rows = parseAnsibleINI(text)
	default:
		rows, err = parseList(text)
	}
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("no hosts found")
	}
	if len(rows) > maxRows {
		return nil, fmt.Errorf("more than %d hosts in one import", maxRows)
	}
	seen := map[string]bool{}
	for i := range rows {
		r := &rows[i]
		if r.Error != "" {
			continue
		}
		h, err := Normalize(r.Host)
		r.Host = h
		switch {
		case err != nil:
			r.Error = err.Error()
		case seen[h.Name]:
			r.Error = "listed more than once"
		}
		seen[h.Name] = true
		var groups []string
		for _, g := range r.Groups {
			g = strings.TrimSpace(g)
			if ValidGroup(g) {
				groups = append(groups, g)
			}
		}
		r.Groups = groups
	}
	return rows, nil
}

// ValidGroup reports whether a group name is acceptable.
func ValidGroup(g string) bool {
	return g != "" && len(g) <= maxGroupName && !strings.ContainsFunc(g, func(c rune) bool { return c < ' ' || c == 0x7f })
}

func detect(text string) string {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") || t == "---":
			continue
		case strings.HasSuffix(t, ":") && !strings.ContainsAny(t, " ,"):
			return "yaml"
		case strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]"):
			return "ini"
		}
		break
	}
	if strings.Contains(text, "ansible_") {
		return "ini"
	}
	return "list"
}

// parseList reads CSV rows "name,address,user,port,key,jump,groups" with an
// optional header naming the columns, or one "user@host:port" per line.
func parseList(text string) ([]Row, error) {
	cr := csv.NewReader(strings.NewReader(text))
	cr.FieldsPerRecord = -1
	cr.Comment = '#'
	cr.TrimLeadingSpace = true
	columns := []string{"name", "address", "user", "port", "key", "jump", "groups", "connect"}
	var rows []Row
	first := true
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read the list: %w", err)
		}
		line, _ := cr.FieldPos(0)
		if first {
			first = false
			if header := headerColumns(rec); header != nil {
				columns = header
				continue
			}
		}
		row := Row{Line: line}
		if len(rec) == 1 {
			row.Host = splitDestination(strings.TrimSpace(rec[0]))
		} else {
			fill(&row, columns, rec)
		}
		rows = append(rows, row)
		if len(rows) > maxRows {
			return rows, nil
		}
	}
}

func fill(row *Row, columns, rec []string) {
	for i, v := range rec {
		if i >= len(columns) {
			row.Error = "too many columns"
			return
		}
		v = strings.TrimSpace(v)
		switch columns[i] {
		case "name":
			row.Host.Name = v
		case "address":
			row.Host.Address = v
		case "user":
			row.Host.User = v
		case "port":
			if v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 {
					row.Error = "port is not a number"
				}
				row.Host.Port = n
			}
		case "key":
			row.Host.IdentityFile = v
		case "jump":
			row.Host.Jump = strings.ReplaceAll(v, ";", ",")
		case "connect":
			row.Host.Connect = v
		case "groups":
			row.Groups = strings.Split(v, ";")
		}
	}
}

func headerColumns(rec []string) []string {
	known := map[string]string{"name": "name", "address": "address", "host": "address", "ip": "address", "user": "user",
		"port": "port", "key": "key", "identity_file": "key", "jump": "jump", "groups": "groups", "group": "groups",
		"connect": "connect", "password_file": "key"}
	out := make([]string, len(rec))
	for i, v := range rec {
		c, ok := known[strings.ToLower(strings.TrimSpace(v))]
		if !ok {
			return nil
		}
		out[i] = c
	}
	return out
}

// splitDestination reads "host", "user@host" and "user@host:port".
func splitDestination(s string) store.InventoryHost {
	var h store.InventoryHost
	if at := strings.LastIndex(s, "@"); at >= 0 {
		h.User, s = s[:at], s[at+1:]
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(port)
		if err != nil {
			n = -1
		}
		s, h.Port = host, n
	}
	h.Address = s
	h.Name = s
	if net.ParseIP(s) != nil {
		h.Name = strings.ReplaceAll(s, ":", "-")
	}
	return h
}
