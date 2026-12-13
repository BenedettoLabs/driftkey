package transport

import (
	"strings"
)

// HostEntry is a concrete host alias declared in an ssh config file.
type HostEntry struct {
	Alias string `json:"alias"`
	// Source is the config file that declares the alias.
	Source string `json:"source"`
}

// ListHosts returns the concrete host aliases declared in the given ssh
// config files (globs allowed), in file order. Wildcard and negated
// patterns are skipped, and each alias is listed once.
func ListHosts(configFiles []string) ([]HostEntry, error) {
	files, cfgs, err := loadSSHConfigFiles(configFiles)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []HostEntry
	for i, c := range cfgs {
		for _, h := range c.Hosts {
			for _, p := range h.Patterns {
				s := p.String()
				if s == "" || strings.ContainsAny(s, "*?!") || seen[s] {
					continue
				}
				seen[s] = true
				out = append(out, HostEntry{Alias: s, Source: files[i]})
			}
		}
	}
	return out, nil
}
