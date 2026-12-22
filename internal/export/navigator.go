package export

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/incident"
)

var techniqueID = regexp.MustCompile(`T\d{4}(\.\d{3})?`)

type layerTechnique struct {
	ID      string `json:"techniqueID"`
	Color   string `json:"color,omitempty"`
	Comment string `json:"comment,omitempty"`
	Enabled bool   `json:"enabled"`
	Show    bool   `json:"showSubtechniques,omitempty"`
}

type layer struct {
	Name        string            `json:"name"`
	Versions    map[string]string `json:"versions"`
	Domain      string            `json:"domain"`
	Description string            `json:"description"`
	Techniques  []layerTechnique  `json:"techniques"`
}

// navigatorLayer is the case's techniques in ATT&CK Navigator layer format 4.5.
func navigatorLayer(inc incident.Incident) layer {
	titles := map[string][]string{}
	hosts := map[string]map[string]bool{}
	for _, e := range inc.Members() {
		for _, id := range techniqueID.FindAllString(e.Technique, -1) {
			if hosts[id] == nil {
				hosts[id] = map[string]bool{}
			}
			hosts[id][e.Target] = true
			if t := line(e.Title); len(titles[id]) < 3 && !slices.Contains(titles[id], t) {
				titles[id] = append(titles[id], t)
			}
		}
	}
	entries := map[string]layerTechnique{}
	for id, t := range titles {
		entries[id] = layerTechnique{ID: id, Color: "#f4a261", Enabled: true,
			Comment: fmt.Sprintf("Seen on %d host(s) in this case: %s", len(hosts[id]), strings.Join(t, "; "))}
	}
	// A sub-technique shows only when its parent is opened.
	for id := range titles {
		if parent, _, sub := strings.Cut(id, "."); sub {
			p, ok := entries[parent]
			if !ok {
				p = layerTechnique{ID: parent, Enabled: true}
			}
			p.Show = true
			entries[parent] = p
		}
	}
	out := layer{Name: "Driftkey case " + safeName(inc.ID, 12), Domain: "enterprise-attack",
		Versions:    map[string]string{"layer": "4.5", "navigator": "4.9.0"},
		Description: "Techniques of the alerts in one Driftkey incident.", Techniques: []layerTechnique{}}
	for _, t := range entries {
		out.Techniques = append(out.Techniques, t)
	}
	slices.SortFunc(out.Techniques, func(a, b layerTechnique) int { return strings.Compare(a.ID, b.ID) })
	return out
}
