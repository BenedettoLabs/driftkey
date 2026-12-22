package baseline

// An authorized_keys file may list one key on several lines. The SSH server
// uses the first line whose limits allow the login, so a from= that does
// not match falls through to a later one. The baseline therefore remembers
// every different set of limits a key has, not only the first line's.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

const (
	maxLimitSets = 10     // other sets of limits kept for comparison
	noLimits     = "none" // a line without options; no real option has this name
)

// keyItems builds one item for each key in each file. The first line gives
// the item its key and options, as before. Lines with other options are
// added to its data; lines repeating the same options add nothing.
func keyItems(keys []collect.AuthKey) []Item {
	type entry struct {
		first  collect.AuthKey
		seen   map[string]bool
		others []collect.AuthKey
	}
	byID := map[string]*entry{}
	var order []string
	for _, k := range keys {
		id := fmt.Sprintf("%s:%s:%s", part(k.User), part(k.File), k.Fingerprint)
		limits := sortedOptions(k.Options)
		e := byID[id]
		switch {
		case e == nil:
			byID[id] = &entry{first: k, seen: map[string]bool{limits: true}}
			order = append(order, id)
		case !e.seen[limits]:
			e.seen[limits] = true
			e.others = append(e.others, k)
		}
	}
	out := make([]Item, 0, len(order))
	for _, id := range order {
		e := byID[id]
		k := e.first
		it := Item{
			Kind:  KindSSHKey,
			Key:   id,
			Label: fmt.Sprintf("%s key %s for %s (%s)", k.Type, k.Fingerprint, k.User, k.File),
			Data:  keyData(k),
		}
		if len(e.others) > 0 {
			addOtherLimits(it.Data, e.others)
		}
		out = append(out, it)
	}
	return out
}

func sortedOptions(opts []string) string {
	s := slices.Clone(opts)
	slices.Sort(s)
	return strings.Join(s, "\n")
}

// addOtherLimits records the other sets of limits: "other_options" for
// reading and comparing, "other_hash" over all of them, and "other_more"
// when not all fit.
func addOtherLimits(data map[string]string, others []collect.AuthKey) {
	all := make([]string, 0, len(others))
	for _, k := range others {
		all = append(all, sortedOptions(k.Options))
	}
	// Sorted, so reordering lines changes nothing, and a line without any
	// limit comes first and is always kept.
	slices.Sort(all)
	data["other_hash"] = short(strings.Join(all, "\n\n"))
	var kept []string
	for _, s := range all {
		if len(kept) == maxLimitSets || len([]rune(s)) > maxOptions {
			data["other_more"] = "more lines with other limits than are shown"
			continue
		}
		if s == "" {
			s = noLimits
		}
		kept = append(kept, s)
	}
	data["other_options"] = strings.Join(kept, "\n\n")
}

// limitSets are the sets of limits kept in a key's data.
func limitSets(data map[string]string) []string {
	if data["other_options"] == "" {
		return nil
	}
	sets := strings.Split(data["other_options"], "\n\n")
	for i, s := range sets {
		if s == noLimits {
			sets[i] = ""
		}
	}
	return sets
}

// widened reports that some line of a key now allows more than every line
// the baseline knew.
func widened(old, cur map[string]string) bool {
	if cur["other_hash"] == "" || cur["other_hash"] == old["other_hash"] {
		return false
	}
	// What was not kept cannot be compared.
	if cur["other_more"] != "" {
		return true
	}
	known := append([]string{old["options"]}, limitSets(old)...)
	return slices.ContainsFunc(limitSets(cur), func(s string) bool {
		return !slices.ContainsFunc(known, func(k string) bool { return covers(k, s) })
	})
}

// covers reports that a line with the limits known already allowed what a
// line with the limits cur does.
func covers(known, cur string) bool {
	a, b := strings.Split(known, "\n"), strings.Split(cur, "\n")
	slices.Sort(a)
	slices.Sort(b)
	switch {
	case slices.Equal(a, b):
		return true
	case known == "":
		// No limits at all. A certificate authority line is another kind of
		// trust, not a looser or tighter limit.
		return !slices.ContainsFunc(b, func(o string) bool { return strings.EqualFold(o, "cert-authority") })
	}
	return !loosened(known, cur)
}
