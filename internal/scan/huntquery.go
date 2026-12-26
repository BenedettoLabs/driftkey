package scan

// Making a suggested search one that can answer. A search that cannot match
// comes back empty, and an empty result reads as "not seen": worse than no
// search at all. So a search is widened where a wrong guess at a detail would
// hide a match, and refused where the records could never show the thing.

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
)

var windowsRe = regexp.MustCompile(`(?i)^[a-z]:\\|^\\\\|^hk(lm|cu|ey_)|\.(exe|dll|ps1|vbs|bat|scr)$|^/?(vssadmin|powershell|cmd|wmic|rundll32|regsvr32|schtasks|certutil|mshta|lsass|psexec)$`)

// watchedFiles are the files and folders whose content Driftkey keeps, by
// their beginning; startupNames are those in every home folder.
var (
	watchedFiles = strings.Fields(`/etc/ld.so.preload /etc/sudoers /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/zsh /etc/zprofile
		/etc/rc.local /etc/rc.d/rc.local /etc/local.d/ /etc/ssh/sshrc /etc/ssh/sshd_config /etc/skel/ /etc/pam.d/ /etc/update-motd.d/
		/etc/cron.hourly/ /etc/cron.daily/ /etc/cron.weekly/ /etc/cron.monthly/ /etc/periodic/ /etc/dnf/ /etc/yum/post-actions/ /etc/modules-load.d/
		/etc/modprobe.d/ /etc/udev/rules.d/ /run/udev/rules.d/ /etc/apt/apt.conf /var/spool/cron/atjobs/ /var/spool/at/ /var/spool/atd/
		/etc/kubernetes/ /var/lib/rancher/ /etc/cni/ /opt/cni/`)
	startupNames = strings.Fields(".bashrc .profile .bash_profile .bash_login .zshrc .bash_aliases .bash_logout rc")
)

func watched(p string) bool {
	if slices.Contains(startupNames, path.Base(p)) {
		return true
	}
	for _, w := range watchedFiles {
		if strings.HasPrefix(p, strings.TrimSuffix(w, "/")) || strings.HasPrefix(w, strings.TrimSuffix(p, "/")+"/") {
			return true
		}
	}
	return false
}

// Fields that hold one word, and those that hold a path.
var (
	wordFields = []string{"name", "user", "port", "uid", "shell", "home", "fingerprint", "type", "process", "proto", "addr", "exe", "path", "source", "file", "check_id"}
	pathFields = []string{"exe", "path", "source", "file", "home"}
	textFields = []string{"command", "exec_start", "content", "comment", "text", "evidence", "power", "image", "workload"}
)

const (
	whyWindows = "it is about Windows, and Driftkey scans Linux hosts"
	whyOutside = "a search of listening ports cannot show whom a host connects to. Addresses in the report are looked for among the connections by themselves"
	whyFile    = "Driftkey keeps only files that the system runs or reads by itself, such as sudo rules and startup files, and this is another one"
	whyVague   = "the search suggested for it does not name one thing to look for"
	whyNever   = "the search suggested for it asks for things that cannot be true together"
)

// newAlert is the check that reports a new item of a kind.
var newAlert = map[string]string{baseline.KindListener: "N1", baseline.KindCron: "S1", baseline.KindUnit: "S2", baseline.KindSSHKey: "S3",
	baseline.KindModule: "S6", baseline.KindUser: "A1", baseline.KindSUID: "A3"}

// widen makes a search find at least what it was meant to, or says why
// Driftkey's records cannot answer it.
func widen(q *fleet.Query) string {
	q.Kind = strings.ToLower(strings.TrimSpace(q.Kind))
	if q.Kind == baseline.KindSUID && len(q.Match) == 1 && watched(q.Match[0].Value) {
		q.Kind = baseline.KindFile
	}
	exact := map[string]string{}
	substance := false // a condition on what a job runs, not on where or when
	for i := range q.Match {
		m := &q.Match[i]
		m.Field, m.Op, m.Value = strings.ToLower(strings.TrimSpace(m.Field)), strings.ToLower(strings.TrimSpace(m.Op)), strings.TrimSpace(m.Value)
		if windowsRe.MatchString(m.Value) {
			return whyWindows
		}
		if slices.Contains(wordFields, m.Field) && strings.ContainsAny(m.Value, " \t") {
			// A description where a name belongs. Driftkey's own alert about a
			// new thing of this kind is the nearest there is.
			if id := newAlert[q.Kind]; id != "" && !q.Without {
				q.Kind, q.Match = fleet.KindAlert, []fleet.Match{{Field: "check_id", Op: "equals", Value: id}}
				return ""
			}
			return whyVague
		}
		if q.Kind == baseline.KindListener && m.Field == "addr" && !m.Not {
			if ip, err := netip.ParseAddr(strings.Trim(m.Value, "[]")); err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return whyOutside
			}
		}
		if m.Field == "port" && m.Op == "equals" {
			if n, err := strconv.Atoi(m.Value); err != nil || n < 1 || n > 65535 {
				return whyVague
			}
		}
		if fields, ok := fleet.Fields[q.Kind]; ok && m.Field != "target" && !slices.Contains(fields, m.Field) {
			// The one-line description holds what a wrongly named field would.
			m.Field, m.Op = "text", "contains"
		}
		if m.Not {
			continue
		}
		switch {
		case m.Op != "equals":
		case slices.Contains(textFields, m.Field):
			m.Op = "contains"
		case slices.Contains(pathFields, m.Field):
			// A folder is often given for a file in it.
			m.Op = "prefix"
		case m.Field == "name" && q.Kind == baseline.KindUnit && !strings.Contains(m.Value, "."):
			m.Op = "prefix"
		case !q.Without:
			if was, ok := exact[m.Field]; ok && !strings.EqualFold(was, m.Value) {
				return whyNever
			}
			exact[m.Field] = m.Value
		}
		if m.Field == "exe" && m.Op == "prefix" && !strings.HasPrefix(m.Value, "/") {
			m.Op, m.Value = "suffix", "/"+m.Value
		}
		substance = substance || m.Field == "command" || m.Field == "text"
	}
	if q.Kind == baseline.KindCron && substance {
		// Reports are vague about where a job is and when it runs, and models
		// guess. What it does is what counts.
		q.Match = slices.DeleteFunc(q.Match, func(m fleet.Match) bool { return m.Field == "source" || m.Field == "schedule" })
	}
	if two := conflicting(q.Match); two && !q.Without {
		return whyNever
	}
	return ""
}

// elsewhere reports a search for a file that Driftkey would not have read, so
// that finding none says nothing.
func elsewhere(q fleet.Query) bool {
	return q.Kind == baseline.KindFile && slices.ContainsFunc(q.Match, func(m fleet.Match) bool {
		if m.Field != "path" || m.Not {
			return false
		}
		if strings.HasPrefix(m.Value, "/") {
			return !watched(m.Value)
		}
		return !slices.ContainsFunc(slices.Concat(watchedFiles, startupNames), func(w string) bool { return strings.Contains(w, m.Value) })
	})
}

// conflicting reports two beginnings of one path that exclude each other.
func conflicting(list []fleet.Match) bool {
	for i, a := range list {
		for _, b := range list[:i] {
			if a.Field == b.Field && a.Op == "prefix" && b.Op == "prefix" && !a.Not && !b.Not && !strings.HasPrefix(a.Value, b.Value) && !strings.HasPrefix(b.Value, a.Value) {
				return true
			}
		}
	}
	return false
}

// byWords reports a search of alerts by words that are not Driftkey's own.
func byWords(q fleet.Query) bool {
	return q.Kind == fleet.KindAlert && slices.ContainsFunc(q.Match, func(m fleet.Match) bool {
		return !m.Not && (m.Field == "text" || m.Field == "evidence")
	})
}
