package incident

// HostCase puts one host's signals together, to hand that host on. It is
// not an incident: nothing says the events belong together. Unlike ForHost
// it keeps the events past MaxEvents as members, so an export misses none.
func HostCase(target string, signals []Signal) Incident {
	var own []Signal
	for _, s := range signals {
		if s.Target == target && len(own) < MaxSignals {
			// An incident's ID and order do not carry over to the host.
			s.Case, s.Order = "", 0
			own = append(own, s)
		}
	}
	if len(own) == 0 {
		return Incident{}
	}
	idx := make([]int, len(own))
	for i := range idx {
		idx[i] = i
	}
	inc := assemble(own, idx, make([][]Clue, len(own)), map[Clue]bool{})
	// Its own ID, so it can never pick up an incident's note or story.
	inc.ID, inc.Title = "host:"+target, "Alerts and changes on "+target
	return inc
}
