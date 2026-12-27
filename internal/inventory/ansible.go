package inventory

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// maxHostGroups bounds the groups, parents included, one host is put in.
const maxHostGroups = 32

var (
	jumpArgRe = regexp.MustCompile(`(?:-J\s*|ProxyJump[= ])([^\s'"]+)`)
	varRe     = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)`)
	rangeRe   = regexp.MustCompile(`\[[0-9a-z]+:[0-9a-z]+\]`)
)

// applyVars copies the Ansible connection variables Driftkey understands.
func applyVars(h *store.InventoryHost, vars map[string]string) {
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := vars[k]; v != "" && !strings.Contains(v, "{{") {
				return v
			}
		}
		return ""
	}
	if v := first("ansible_host", "ansible_ssh_host"); v != "" {
		h.Address = v
	}
	if v := first("ansible_user", "ansible_ssh_user"); v != "" {
		h.User = v
	}
	if v := first("ansible_port", "ansible_ssh_port"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			n = -1
		}
		h.Port = n
	}
	if v := first("ansible_ssh_private_key_file", "ansible_private_key_file"); v != "" {
		h.IdentityFile = v
	}
	if c := first("ansible_connection"); c == "winrm" || c == "psrp" {
		h.Connect = transport.WinRM
		if h.Port == transport.WinRMPort(transport.WinRMHTTP) {
			h.Connect = transport.WinRMHTTP
		}
		h.IdentityFile = "" // Ansible keeps the password itself, which Driftkey does not read
	}
	if m := jumpArgRe.FindStringSubmatch(vars["ansible_ssh_common_args"]); m != nil {
		h.Jump = m[1]
	}
}

type ansibleHosts struct {
	order    []string
	vars     map[string]map[string]string // host variables
	groups   map[string][]string          // host -> groups
	gvars    map[string]map[string]string // group variables
	children map[string][]string          // group -> child groups
}

func newAnsibleHosts() *ansibleHosts {
	return &ansibleHosts{vars: map[string]map[string]string{}, groups: map[string][]string{},
		gvars: map[string]map[string]string{}, children: map[string][]string{}}
}

func (a *ansibleHosts) add(name, group string, vars map[string]string) {
	if a.vars[name] == nil {
		a.order = append(a.order, name)
		a.vars[name] = map[string]string{}
	}
	for k, v := range vars {
		a.vars[name][k] = v
	}
	if group != "" && group != "all" && group != "ungrouped" {
		a.groups[name] = append(a.groups[name], group)
	}
}

// rows applies group variables and parent groups. Host variables win over a
// child group's, which win over a parent's, which win over "all".
func (a *ansibleHosts) rows() []Row {
	parents := map[string][]string{}
	for _, p := range sorted(a.children) {
		for _, c := range a.children[p] {
			parents[c] = append(parents[c], p)
		}
	}
	var rows []Row
	for _, name := range a.order {
		var groups []string
		seen := map[string]bool{}
		queue := append([]string{}, a.groups[name]...)
		// A host's groups, parents included, are bounded, so a long chain
		// of parent groups cannot multiply across thousands of hosts.
		for len(queue) > 0 && len(groups) < maxHostGroups {
			g := queue[0]
			queue = queue[1:]
			if seen[g] || g == "all" || g == "ungrouped" {
				continue
			}
			seen[g] = true
			groups = append(groups, g)
			queue = append(queue, parents[g]...)
		}
		vars := map[string]string{}
		set := func(src map[string]string) {
			for k, v := range src {
				vars[k] = v
			}
		}
		set(a.gvars["all"])
		for i := len(groups) - 1; i >= 0; i-- {
			set(a.gvars[groups[i]])
		}
		set(a.vars[name])
		row := Row{Host: store.InventoryHost{Name: name}, Groups: groups}
		applyVars(&row.Host, vars)
		if rangeRe.MatchString(name) {
			row.Error = "host ranges like web[01:10] are not supported; list each host"
		}
		rows = append(rows, row)
	}
	return rows
}

func parseAnsibleINI(text string) []Row {
	a := newAnsibleHosts()
	group, kind := "", ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			group, kind, _ = strings.Cut(line[1:len(line)-1], ":")
			continue
		}
		vars := map[string]string{}
		for _, m := range varRe.FindAllStringSubmatch(line, -1) {
			vars[m[1]] = strings.Trim(m[2], `"'`)
		}
		switch kind {
		case "vars":
			if a.gvars[group] == nil {
				a.gvars[group] = map[string]string{}
			}
			for k, v := range vars {
				a.gvars[group][k] = v
			}
		case "children":
			a.children[group] = append(a.children[group], strings.Fields(line)[0])
		default:
			if len(a.order) <= maxRows {
				a.add(strings.Fields(line)[0], group, vars)
			}
		}
	}
	return a.rows()
}

type yamlGroup struct {
	Hosts    map[string]map[string]any `yaml:"hosts"`
	Vars     map[string]any            `yaml:"vars"`
	Children map[string]*yamlGroup     `yaml:"children"`
}

func parseAnsibleYAML(text string) ([]Row, error) {
	var top map[string]*yamlGroup
	if err := yaml.Unmarshal([]byte(text), &top); err != nil {
		return nil, fmt.Errorf("read the YAML inventory: %w", err)
	}
	a := newAnsibleHosts()
	strs := func(m map[string]any) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			switch v := v.(type) {
			case string:
				out[k] = v
			case int:
				out[k] = strconv.Itoa(v)
			}
		}
		return out
	}
	var walk func(name string, g *yamlGroup, depth int)
	walk = func(name string, g *yamlGroup, depth int) {
		if g == nil || depth > 10 || len(a.order) > maxRows {
			return
		}
		a.gvars[name] = strs(g.Vars)
		for _, h := range sorted(g.Hosts) {
			a.add(h, name, strs(g.Hosts[h]))
		}
		for _, c := range sorted(g.Children) {
			a.children[name] = append(a.children[name], c)
			walk(c, g.Children[c], depth+1)
		}
	}
	for _, name := range sorted(top) {
		walk(name, top[name], 0)
	}
	return a.rows(), nil
}

func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
