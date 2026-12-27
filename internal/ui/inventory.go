package ui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/inventory"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// maxImportBody leaves room for JSON escaping around the largest import.
const maxImportBody = 2*inventory.MaxImportBytes + 1024

// approveListed trusts a new host key only when the user approved its
// fingerprint.
func approveListed(fingerprints []string) func(string, ssh.PublicKey) bool {
	return func(_ string, k ssh.PublicKey) bool {
		return slices.Contains(fingerprints, ssh.FingerprintSHA256(k))
	}
}

// unknownKey turns an unapproved host key into a reply the page can ask about.
func unknownKey(err error) (int, any, bool) {
	var u *transport.UnknownHostKeyError
	if !errors.As(err, &u) {
		return 0, nil, false
	}
	return http.StatusConflict, map[string]any{
		"error":       "this host has not been trusted yet",
		"unknown_key": map[string]string{"host": u.Host, "fingerprint": u.Fingerprint, "shown": u.Shown(), "compare": u.Compare()},
	}, true
}

func (s *Server) needStore() (int, any, bool) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled"), false
	}
	return 0, nil, true
}

func (s *Server) handleInventory(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusOK, map[string]any{"hosts": []store.InventoryHost{}}
	}
	hosts, err := s.opts.Store.Inventory(r.Context())
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"hosts": hosts}
}

// handleSaveHost adds a host, or replaces the one with the same name.
func (s *Server) handleSaveHost(r *http.Request) (int, any) {
	if code, body, ok := s.needStore(); !ok {
		return code, body
	}
	var req struct {
		store.InventoryHost
		Groups []string `json:"groups"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	h, err := inventory.Normalize(req.InventoryHost)
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	var groups []string
	for _, g := range req.Groups {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		if !inventory.ValidGroup(g) {
			return http.StatusBadRequest, apiError("a group name is too long or has control characters")
		}
		groups = append(groups, g)
	}
	if err := s.opts.Store.SaveInventory(r.Context(), []store.InventoryHost{h}, map[string][]string{h.Name: groups}); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"host": h}
}

func (s *Server) handleDeleteHost(r *http.Request) (int, any) {
	if code, body, ok := s.needStore(); !ok {
		return code, body
	}
	if err := s.opts.Store.DeleteInventory(r.Context(), r.PathValue("name")); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"ok": true}
}

// handleRemoveHost forgets a host and everything recorded about it.
func (s *Server) handleRemoveHost(r *http.Request) (int, any) {
	if code, body, ok := s.needStore(); !ok {
		return code, body
	}
	if err := s.opts.Store.RemoveHost(r.Context(), r.PathValue("target")); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"ok": true}
}

// handleImport reads a list of hosts. It only previews the rows unless "save"
// is set, and then saves the ones without errors.
func (s *Server) handleImport(r *http.Request) (int, any) {
	if code, body, ok := s.needStore(); !ok {
		return code, body
	}
	var req struct {
		Text string `json:"text"`
		Save bool   `json:"save"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxImportBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return http.StatusBadRequest, apiError("bad request body or list too large")
	}
	rows, err := inventory.Parse([]byte(req.Text))
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	existing, err := s.opts.Store.Inventory(r.Context())
	if err != nil {
		return storeError(err)
	}
	have := map[string]bool{}
	for _, h := range existing {
		have[h.Name] = true
	}
	type row struct {
		inventory.Row
		// Replaces is true when a host of this name was already added.
		Replaces bool `json:"replaces,omitempty"`
	}
	out := []row{}
	var good []store.InventoryHost
	groups := map[string][]string{}
	for _, x := range rows {
		out = append(out, row{Row: x, Replaces: x.Error == "" && have[x.Host.Name]})
		if x.Error == "" {
			good = append(good, x.Host)
			groups[x.Host.Name] = x.Groups
		}
	}
	saved := 0
	if req.Save && len(good) > 0 {
		if err := s.opts.Store.SaveInventory(r.Context(), good, groups); err != nil {
			return storeError(err)
		}
		saved = len(good)
	}
	return http.StatusOK, map[string]any{"rows": out, "good": len(good), "saved": saved}
}

// handleCheck tests that a host can be reached, logged in to and read.
func (s *Server) handleCheck(r *http.Request) (int, any) {
	var req struct {
		Target string   `json:"target"`
		Trust  []string `json:"trust"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	target := strings.TrimSpace(req.Target)
	if err := validTarget(target); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if !isAdmin(r.Context()) && !s.savedHost(r.Context(), target) {
		return http.StatusForbidden, apiError("only an admin can connect to a host that is not saved yet")
	}
	if transport.IsImported(target) {
		return http.StatusBadRequest, apiError(scan.ErrImported.Error())
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return http.StatusTooManyRequests, apiError("other scans are running; wait for one to finish")
	}
	t, _, err := scan.Open(r.Context(), s.opts.Config, s.opts.Store, target, s.opts.SSHConfigs, transport.SSHOptions{
		Approve: approveListed(req.Trust),
	})
	if err != nil {
		if code, body, ok := unknownKey(err); ok {
			return code, body
		}
		return http.StatusOK, map[string]any{"ok": false, "error": err.Error()}
	}
	defer t.Close()
	return http.StatusOK, map[string]any{"ok": true, "result": transport.Probe(r.Context(), t)}
}

// handleSetup writes the script the user runs on a target to prepare it.
func (s *Server) handleSetup(r *http.Request) (int, any) {
	var req struct {
		Key  string `json:"key"`
		From string `json:"from"`
		User string `json:"user"`
		// Locked allows only Driftkey's own scripts as root.
		Locked bool `json:"locked"`
		// System is empty for Linux, "windows" or "winrm".
		System string `json:"system"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	script, err := setupScript(strings.TrimSpace(req.Key), req.From, req.User, req.System, req.Locked)
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	return http.StatusOK, map[string]any{"script": script}
}

// setupScript reads a public key file and builds the script around it. Only
// *.pub files are read, and only a key found in one reaches the reply.
func setupScript(keyPath, from, user, system string, locked bool) (string, error) {
	switch system {
	case "", "windows":
	case "winrm": // needs no key
		return inventory.WindowsSetupScript("", from, user, true)
	default:
		return "", errors.New("the system must be windows, winrm or left out")
	}
	if !strings.HasSuffix(keyPath, ".pub") {
		return "", errors.New("give the public key file, ending in .pub")
	}
	f, err := os.Open(config.ExpandHome(keyPath))
	if err != nil {
		return "", errors.New("that key file cannot be read; create it first with the command shown")
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", errors.New("that is not a file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 16<<10))
	if err != nil {
		return "", errors.New("that key file cannot be read")
	}
	if system == "windows" {
		return inventory.WindowsSetupScript(string(data), from, user, false)
	}
	return inventory.SetupScript(string(data), from, user, locked)
}
