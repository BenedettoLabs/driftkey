package baseline

// Changes to things that were already in the baseline: the rights of a
// set-user-id file and the options of an SSH key.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

const maxOptions = 2000 // characters of a key's options kept for display

// keyData is the baseline data of an authorized key. The options are
// always recorded, so their absence means an older baseline. The hash
// ignores their order.
func keyData(k collect.AuthKey) map[string]string {
	shown := strings.Join(k.Options, "\n")
	if r := []rune(shown); len(r) > maxOptions {
		shown = string(r[:maxOptions])
	}
	sorted := slices.Clone(k.Options)
	slices.Sort(sorted)
	return map[string]string{"user": k.User, "file": k.File, "type": k.Type, "fingerprint": k.Fingerprint,
		"comment": k.Comment, "options": shown, "options_hash": short(strings.Join(sorted, "\n"))}
}

// Changed reports a change to an SSH key, set-user-id file or container that matters.
// A value recorded for the first time, or one that could not be read, is
// not a change.
func Changed(old, cur Item) bool {
	switch cur.Kind {
	case KindSSHKey:
		before, had := old.Data["options_hash"]
		return had && (before != cur.Data["options_hash"] || widened(old.Data, cur.Data))
	case KindContainer:
		return morePower(old.Data, cur.Data)
	case KindSUID:
		for _, k := range []string{"owner", "mode"} {
			if a, b := old.Data[k], cur.Data[k]; a != "" && b != "" && a != b {
				return true
			}
		}
	}
	return false
}

func keyFinding(f *checks.Finding, it, old Item) {
	d := it.Data
	f.Technique, f.Severity = "T1098.004", checks.Low
	wider := widened(old.Data, d)
	if wider || loosened(old.Data["options"], d["options"]) && d["options_hash"] != old.Data["options_hash"] {
		f.Severity = checks.High
	}
	f.Title = fmt.Sprintf("SSH key options changed for %s", d["user"])
	f.Detail = "The limits on a key in " + d["file"] + " are different from the baseline. Options such as restrict, command= and from= " +
		"control what the holder of this key can do and from where. If you did not change them, treat it as a backdoor."
	if wider {
		f.Title = fmt.Sprintf("Another line for an SSH key of %s allows more", d["user"])
		f.Detail = "A key in " + d["file"] + " is listed more than once, and one of its lines allows more than any line in the baseline. " +
			"The SSH server uses the first line whose limits permit the login, so check every line for this key. If you did not add it, treat it as a backdoor."
		if old.Data["other_options"] != "" {
			f.Evidence["previous_other_options"] = old.Data["other_options"]
		}
	}
	delete(f.Evidence, "options_hash")
	delete(f.Evidence, "other_hash")
	f.Evidence["previous_options"] = orNone(old.Data["options"])
	f.Evidence["options"] = orNone(d["options"])
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// loosened reports that a key may now do more: an option was removed or
// altered, or one was added that does not only limit the key.
func loosened(old, cur string) bool {
	before, after := strings.Split(old, "\n"), strings.Split(cur, "\n")
	hadFrom := slices.ContainsFunc(before, func(o string) bool { return strings.HasPrefix(strings.ToLower(o), "from=") })
	for _, o := range before {
		if o != "" && !slices.Contains(after, o) {
			return true
		}
	}
	added := false
	for _, o := range after {
		if o == "" || slices.Contains(before, o) {
			continue
		}
		added = true
		l := strings.ToLower(o)
		switch {
		case l == "restrict", l == "verify-required", strings.HasPrefix(l, "no-"), strings.HasPrefix(l, "expiry-time="):
		case strings.HasPrefix(l, "from=") && !hadFrom:
		default:
			return true
		}
	}
	// Nothing visibly added or removed means the difference is past the
	// part that is kept.
	return !added
}

func suidChangeFinding(f *checks.Finding, it, old Item) {
	d := it.Data
	mode, err := strconv.ParseUint(d["mode"], 8, 32)
	f.Technique = "T1548.001"
	switch {
	case err != nil || mode&0o4002 != 0: // set-user-id, or anyone may write it
		f.Severity = checks.High
	case mode&0o2000 != 0:
		f.Severity = checks.Medium
	default:
		f.Severity = checks.Low
	}
	f.Title = fmt.Sprintf("Rights changed on a privileged program: %s (%s %s)", d["path"], orUnknown(d["owner"]), d["mode"])
	f.Detail = "The owner or mode of this set-user-id or set-group-id file is different from the baseline: it was " +
		old.Data["owner"] + " " + old.Data["mode"] + " and is now " + d["owner"] + " " + d["mode"] + ". " +
		"Updates sometimes do this; attackers do it to get root back. Check it against its package (dpkg -V or rpm -V)."
	f.Evidence["previous_owner"], f.Evidence["previous_mode"] = old.Data["owner"], old.Data["mode"]
}
