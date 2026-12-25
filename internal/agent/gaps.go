package agent

// Gap is something Driftkey could not see, and the hosts it could not see it
// on. The words are Driftkey's own, never text from a host.
type Gap struct {
	What  string   `json:"what"`
	Hosts []string `json:"hosts"`
	// MoreHosts counts hosts left out of Hosts.
	MoreHosts int `json:"more_hosts,omitempty"`
}

// GapRule is what a model is told when "not_checked" is in its data.
const GapRule = `"not_checked" in the data is Driftkey's own list of what it could not see. ` +
	`Never call a host clean or safe, and when a gap matters to your answer, say what was not checked.`

// gapRule adds GapRule to a system prompt that has gaps to go with it.
func gapRule(system string, gaps int) string {
	if gaps == 0 {
		return system
	}
	return system + "\n\n" + GapRule
}
