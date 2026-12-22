package checks

import (
	"sort"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// ---- P9: a process is hidden from the process list ----

type hiddenProc struct{}

func (hiddenProc) ID() string        { return "P9" }
func (hiddenProc) Technique() string { return "T1564" }

// Run reports one finding per thing that hides processes: the same mount over
// several /proc entries, or the same program in the same cgroup, is one.
func (c hiddenProc) Run(f collect.Facts) []Finding {
	users := map[int]string{}
	for _, u := range f.Users {
		users[u.UID] = u.Name
	}
	var (
		out  []Finding
		at   = map[string]int{}
		pids = map[string][]int{}
	)
	for _, h := range f.HiddenProcs {
		pid := strconv.Itoa(h.PID)
		var fd Finding
		switch h.Kind {
		case "mount":
			_, below, _ := strings.Cut(strings.TrimPrefix(h.MountPoint, "/proc/"), "/")
			root := h.Root
			if h.FSType == "proc" { // the root is another process's number
				root = digitRun.ReplaceAllString(root, "#")
			}
			fd = Finding{
				Technique: "T1564.013",
				Title:     "Something is mounted over /proc for process " + pid + ", which hides it",
				Detail: "A file system is mounted on top of this process's entry in /proc, so ps, top and other tools that read it " +
					"cannot see what the process is. Attackers do this to hide a running program. Normal software has no reason to do it.",
				Evidence: map[string]string{"pid": pid, "mount_point": h.MountPoint, "source": h.Source, "fstype": h.FSType, "root": h.Root},
				Key:      "P9:mount:" + h.FSType + ":" + h.Source + ":" + root + ":" + below,
			}
		case "unlisted":
			group := strings.TrimSuffix(strings.TrimPrefix(h.Cgroup, "/sys/fs/cgroup"), "/cgroup.procs")
			if group == "" {
				group = "/"
			}
			ev := map[string]string{"pid": pid, "comm": h.Name, "cgroup": group}
			if h.UID >= 0 {
				ev["uid"], ev["user"] = strconv.Itoa(h.UID), users[h.UID]
			}
			fd = Finding{
				Technique: c.Technique(),
				Title:     "A process is missing from the process list: " + h.Name + " (" + pid + ")",
				Detail: "The system still has this process and it can be opened by its number, but it does not appear when /proc is listed. " +
					"A rootkit that changes what programs see does this, for example a library in /etc/ld.so.preload.",
				Evidence: ev,
				Key:      "P9:unlisted:" + h.Name + ":" + digitRun.ReplaceAllString(group, "#"),
			}
		default:
			continue
		}
		fd.CheckID, fd.Severity = c.ID(), Critical
		if _, ok := at[fd.Key]; !ok {
			at[fd.Key] = len(out)
			out = append(out, fd)
		}
		pids[fd.Key] = append(pids[fd.Key], h.PID)
	}
	for key, i := range at {
		list := pids[key]
		if len(list) < 2 {
			continue
		}
		sort.Ints(list)
		var s []string
		for _, p := range list[:min(len(list), 20)] {
			s = append(s, strconv.Itoa(p))
		}
		out[i].Evidence["pids"] = strings.Join(s, ", ")
		out[i].Title += " (" + strconv.Itoa(len(list)) + " entries)"
	}
	return out
}
