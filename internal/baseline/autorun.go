package baseline

// Files other than shell startup files that the system runs code from by
// itself. They are watched files (KindFile) with their own wording, coverage
// and idea of what looks like an attacker's line.

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// CheckAutorun reports a new or changed file of this sort, except cron script
// folders and at jobs, which are scheduled jobs (CheckCron).
const CheckAutorun = "S7"

// Groups of these files. Each is covered apart from the other watched files.
const (
	GroupPAM        = "pam"
	GroupSSHD       = "sshd"
	GroupUdev       = "udev"
	GroupMOTD       = "motd"
	GroupPkgHook    = "pkghook"
	GroupCronScript = "cronscript"
	GroupAtJob      = "atjob"
	GroupSkel       = "skel" // startup files copied to every new account
	GroupSSHRC      = "sshrc"
	GroupModLoad    = "modload"
	GroupModprobe   = "modprobe"
)

// AutorunGroups lists the groups that the autorun collector reads.
var AutorunGroups = []string{GroupPAM, GroupSSHD, GroupUdev, GroupMOTD, GroupPkgHook, GroupCronScript, GroupAtJob, GroupSkel, GroupSkelMore, GroupModLoad, GroupModprobe}

var autorunPlaces = []struct{ prefix, group string }{
	{"/etc/pam.d/", GroupPAM},
	{"/etc/ssh/sshd_config", GroupSSHD},
	{"/etc/udev/rules.d/", GroupUdev},
	{"/run/udev/rules.d/", GroupUdev},
	{"/etc/update-motd.d/", GroupMOTD},
	{"/etc/apt/apt.conf", GroupPkgHook},
	{"/etc/dnf/", GroupPkgHook},
	{"/etc/yum/", GroupPkgHook},
	{"/etc/cron.hourly/", GroupCronScript},
	{"/etc/cron.daily/", GroupCronScript},
	{"/etc/cron.weekly/", GroupCronScript},
	{"/etc/cron.monthly/", GroupCronScript},
	{"/etc/periodic/", GroupCronScript},
	{"/var/spool/cron/atjobs/", GroupAtJob},
	{"/var/spool/at/", GroupAtJob},
	{"/var/spool/atd/", GroupAtJob},
	{"/etc/skel/", GroupSkel},
	{"/etc/ssh/sshrc", GroupSSHRC},
	{"/etc/modules-load.d/", GroupModLoad},
	{"/etc/modprobe.d/", GroupModprobe},
	{"/etc/kubernetes/manifests/", GroupManifest},
	{"/var/lib/rancher/k3s/agent/pod-manifests/", GroupManifest},
	{"/var/lib/rancher/rke2/agent/pod-manifests/", GroupManifest},
	{"/var/lib/rancher/k3s/server/manifests/", GroupManifest},
	{"/var/lib/rancher/rke2/server/manifests/", GroupManifest},
	{"/var/lib/k0s/manifests/", GroupManifest},
	{"/opt/cni/bin/", GroupCNI},
	{"/etc/cni/net.d/", GroupCNI},
	{"/var/lib/rancher/k3s/data/cni/", GroupCNI},
	{"/var/lib/rancher/k3s/agent/etc/cni/net.d/", GroupCNI},
	{"/var/snap/microk8s/current/opt/cni/bin/", GroupCNI},
	{"/var/snap/microk8s/current/args/cni-network/", GroupCNI},
}

// AutorunGroup names the group of a watched file, "" for the shell startup
// files, the preload list and the sudo rules.
func AutorunGroup(p string) string {
	for _, a := range autorunPlaces {
		if strings.HasPrefix(p, a.prefix) {
			return a.group
		}
	}
	if strings.HasSuffix(p, "/.ssh/rc") {
		return GroupSSHRC
	}
	return ""
}

const maxRuns = 2000 // characters of the notable lines kept

// autorunData adds what stands out in a file to its item: "runs", the lines
// that decide what is run or who gets in, and "risky", the first line that
// looks like an attacker's. All collected lines are read, not only those kept
// for display.
func autorunData(f collect.WatchedFile, d map[string]string) {
	group := AutorunGroup(f.Path)
	switch group {
	case "", GroupCNI:
		return
	case GroupManifest:
		manifestData(f, d)
		return
	}
	if group == GroupSkel && slices.Contains(f.Lines, collect.CutMark) {
		d["cut"] = "yes"
	}
	var runs []string
	seen := map[string]bool{}
	size := 0
	for _, l := range joinContinued(f.Lines) {
		run, risky := autorunLine(group, l)
		if risky && d["risky"] == "" {
			d["risky"] = label(l)
		}
		// Risky lines are kept apart from the size limit, so that ordinary
		// lines before them cannot push them out.
		if (run || risky) && !seen[l] && (risky || size < maxRuns) {
			seen[l] = true
			size += len(l)
			runs = append(runs, label(l))
		}
	}
	// Copies of these files are judged as startup files, by all their lines
	// together, so they are too.
	if group == GroupSkel && d["risky"] == "" {
		if m := riskyContent.FindString(strings.Join(f.Lines, "\n")); m != "" {
			d["risky"] = label(m)
			runs = append(runs, d["risky"])
		}
	}
	if len(runs) > 0 {
		d["runs"] = strings.Join(runs, "\n")
	}
}

// maxStock is the largest startup file taken as an example for others.
const maxStock = 16 << 10

// joinContinued joins lines that end in a backslash with the next one.
func joinContinued(lines []string) []string {
	var out []string
	cur := ""
	for _, l := range lines {
		if rest, ok := strings.CutSuffix(l, `\`); ok && len(cur) < 4096 {
			cur += rest
			continue
		}
		out = append(out, cur+l)
		cur = ""
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// autorunLine judges one line of a file in the group.
func autorunLine(group, line string) (run, risky bool) {
	switch group {
	case GroupPAM:
		return pamLine(line)
	case GroupSSHD:
		return sshdLine(line)
	case GroupUdev:
		// Ordinary rules run programs too, so only risky ones stand out.
		for _, m := range udevRun.FindAllStringSubmatch(line, 32) {
			if riskyRun(strings.ReplaceAll(m[1], `\"`, `"`)) {
				return true, true
			}
		}
		return false, false
	case GroupPkgHook:
		risky = riskyRun(actionPrefix.ReplaceAllString(line, ""))
		for _, m := range quoted.FindAllStringSubmatch(line, 32) {
			risky = risky || riskyRun(m[1])
		}
		return risky, risky
	case GroupModLoad:
		return false, false // names of kernel modules
	case GroupModprobe:
		return modprobeLine(line)
	}
	risky = riskyRun(line) || group == GroupSkel && RiskyFileContent(line)
	return risky, risky
}

var (
	udevRun = regexp.MustCompile(`(?:RUN(?:\{program\})?|PROGRAM|IMPORT\{program\})\s*[-+!:=]{1,2}\s*"((?:\\.|[^"\\])*)"`)
	quoted  = regexp.MustCompile(`"([^"]*)"`)
	// actionPrefix is what comes before the command in a dnf or yum action.
	actionPrefix = regexp.MustCompile(`^(?:[^:\s]*:){2,4}`)
	segments     = regexp.MustCompile("[;|&(){}`]+|\\$\\(")
	homeOrHidden = regexp.MustCompile(`^(/home/|/root/)|/\.[^./]`)
)

// badPlace reports a program or file in a temporary, home or hidden folder.
func badPlace(p string) bool {
	p = strings.Trim(p, `"'`)
	return strings.HasPrefix(p, "/") && (riskyExe(p) || strings.HasPrefix(p, "/run/user/") || homeOrHidden.MatchString(p))
}

// shellWords come before the program in a line of shell.
var shellWords = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true,
	"!": true, "exec": true, "eval": true, "command": true, "timeout": true, "env": true, "nohup": true, "setsid": true, "nice": true,
	"sudo": true, "flock": true}

// riskyRun reports a command line that runs something from a temporary, home
// or hidden folder, or does what attackers' lines do. Only mentioning such a
// folder, as cleaning scripts do, does not count.
func riskyRun(line string) bool {
	if shebang, ok := strings.CutPrefix(line, "#!"); ok {
		line = shebang
	}
	if RiskyFileContent(tmpDir.ReplaceAllString(line, "/x/")) {
		return true
	}
	for _, seg := range segments.Split(line, 64) {
		words := strings.Fields(seg)
		i := 0
		for ; i < len(words); i++ {
			w := strings.TrimLeft(words[i], `-@+"'`)
			// Skip wrappers, their options and numbers, and variables.
			if !shellWords[path.Base(w)] && w != "" && !strings.HasPrefix(words[i], "-") && !strings.Contains(w, "=") && (w[0] < '0' || w[0] > '9') {
				break
			}
		}
		if i == len(words) {
			continue
		}
		prog := strings.Trim(strings.TrimLeft(words[i], `-@+`), `"'`)
		if badPlace(prog) {
			return true
		}
		if prog == "." || prog == "source" || interpreter.MatchString(path.Base(prog)) {
			for _, a := range words[i+1:] {
				if strings.HasPrefix(a, "-") {
					continue
				}
				// The script is the first argument that is not an option.
				if badPlace(a) || tmpDir.MatchString(a) {
					return true
				}
				break
			}
		}
	}
	return false
}

var systemLibDirs = []string{"/lib/", "/lib64/", "/lib32/", "/usr/lib/", "/usr/lib64/", "/usr/lib32/"}

// pamLine reports a PAM line that runs a program, or loads a module from
// outside the system library folders.
func pamLine(line string) (run, risky bool) {
	f := strings.Fields(line)
	for i, w := range f {
		if !strings.HasSuffix(w, ".so") {
			continue
		}
		if strings.Contains(w, "/") {
			system := false
			for _, d := range systemLibDirs {
				system = system || strings.HasPrefix(path.Clean(w), d)
			}
			run, risky = !system, badPlace(path.Clean(w))
		}
		if path.Base(w) == "pam_exec.so" {
			run = true
			args := f[i+1:]
			// Options come before the program.
			for len(args) > 0 && !strings.HasPrefix(args[0], "/") {
				args = args[1:]
			}
			risky = risky || riskyRun(strings.Join(args, " "))
		}
		if letsAnyoneIn(f[0], strings.Join(f[1:i], " "), path.Base(w), strings.Join(f[i+1:], " ")) {
			return true, true
		}
		return run, risky
	}
	return false, false
}

// letsAnyoneIn reports a login rule that ends the check with success, or skips
// the rules after it, without asking for a password. pam_permit.so always
// succeeds; stock files use it for logins only as "required", after the modules
// that decide. pam_succeed_if.so only compares the account's name, group and
// the like. Stock files skip rules with it (Red Hat: smart cards for some
// services), so only ending the check counts there, except for the group that
// Debian's and Ubuntu's login screens let in without a password.
func letsAnyoneIn(kind, control, module, args string) bool {
	if !strings.EqualFold(strings.TrimPrefix(kind, "-"), "auth") {
		return false
	}
	act := onSuccess(control)
	switch module {
	case "pam_permit.so":
		n, err := strconv.Atoi(act)
		return act == "done" || err == nil && n > 0
	case "pam_succeed_if.so":
		return act == "done" && !strings.Contains(" "+args+" ", " user ingroup nopasswdlogin ")
	}
	return false
}

// onSuccess is what a PAM control field does when the module succeeds: "done"
// ends the check, a number skips that many rules.
func onSuccess(control string) string {
	control = strings.ToLower(control)
	if control == "sufficient" {
		return "done"
	}
	act := ""
	for _, w := range strings.Fields(strings.Trim(control, "[] ")) {
		k, v, _ := strings.Cut(w, "=")
		if k == "success" {
			return v
		}
		if k == "default" {
			act = v
		}
	}
	return act
}

// sshdLine reports a server setting that runs a program or widens who may
// log in.
func sshdLine(line string) (run, risky bool) {
	name, value := line, ""
	if i := strings.IndexAny(line, " \t="); i >= 0 {
		name, value = line[:i], strings.TrimLeft(line[i:], " \t=")
	}
	value = strings.TrimSpace(value)
	plain := strings.Trim(value, `"`)
	set := plain != "" && !strings.EqualFold(plain, "none")
	switch strings.ToLower(name) {
	case "authorizedkeyscommand", "authorizedprincipalscommand":
		return set, set && riskyRun(plain)
	case "forcecommand":
		return set && plain != "internal-sftp", set && riskyRun(plain)
	case "permitrootlogin", "permitemptypasswords":
		return strings.EqualFold(plain, "yes"), false
	case "trustedusercakeys":
		return set, set && badPlace(plain)
	case "subsystem":
		f := strings.Fields(value)
		if len(f) < 2 || f[1] == "internal-sftp" {
			return false, false
		}
		usual := path.Base(f[1]) == "sftp-server" && systemProgram(f[1]) && !strings.HasPrefix(f[1], "/usr/local/")
		return !usual, riskyRun(strings.Join(f[1:], " "))
	case "authorizedkeysfile":
		for _, p := range strings.Fields(value) {
			p = strings.Trim(p, `"`)
			rest := strings.TrimPrefix(p, "%h/")
			if strings.EqualFold(p, "none") || rest == ".ssh/authorized_keys" || rest == ".ssh/authorized_keys2" || strings.HasPrefix(path.Clean(p), "/etc/ssh/") {
				continue
			}
			run = true
			// Relative paths are inside the account's home folder.
			inside := strings.TrimPrefix(rest, ".ssh/")
			risky = risky || badPlace(p) || !strings.HasPrefix(p, "/") && homeOrHidden.MatchString("/x/"+inside)
		}
		return run, risky
	}
	return false, false
}

// moduleTools are the programs that ordinary install and remove lines use, to
// load or unload related modules or to turn a module off.
var moduleTools = map[string]bool{"modprobe": true, "rmmod": true, "lsmod": true, "true": true, "false": true, ":": true,
	"grep": true, "xargs": true, "sysctl": true, "echo": true, "sleep": true}

// noOutput matches the redirections that only drop or join output.
var noOutput = regexp.MustCompile(`[0-9]*>>?\s*(?:/dev/null\b|&[0-9])`)

// modprobeLine reports a kernel module setting that runs a program: modprobe
// runs the command of an "install" or "remove" line as root in place of
// loading or unloading the module.
func modprobeLine(line string) (run, risky bool) {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "install" && f[0] != "remove" {
		return false, false
	}
	cmd := noOutput.ReplaceAllString(strings.Join(f[2:], " "), " ")
	risky = riskyRun(cmd)
	// It writes a file, or runs a command inside another one's words.
	run = strings.Contains(cmd, ">") || strings.Contains(cmd, "$(") || strings.Contains(cmd, "`") || strings.Contains(cmd, "<(")
	for _, seg := range segments.Split(cmd, 64) {
		words := strings.Fields(seg)
		if len(words) == 0 {
			continue
		}
		prog := strings.Trim(words[0], `"'`)
		name := path.Base(prog)
		if !moduleTools[name] || strings.Contains(prog, "/") && path.Dir(prog) != "/bin" && path.Dir(prog) != "/sbin" && path.Dir(prog) != "/usr/bin" && path.Dir(prog) != "/usr/sbin" {
			run = true
		}
		for _, w := range words[1:] {
			w = strings.Trim(w, `"'`)
			switch {
			case name == "insmod" || name == "modprobe":
				// A module file, or another folder to take modules from.
				_, v, _ := strings.Cut(w, "=")
				risky = risky || badPlace(w) || badPlace(v)
			case name == "sysctl" && strings.Contains(w, "="):
				run = true // some settings name a program the kernel runs
			case name == "xargs" && !strings.HasPrefix(w, "-") && !moduleTools[path.Base(w)]:
				run = true
			}
		}
	}
	return run || risky, risky
}

// newRuns reports a notable line that the old item did not have.
func newRuns(d, old map[string]string) bool {
	had := map[string]bool{}
	for _, l := range strings.Split(old["runs"], "\n") {
		had[l] = true
	}
	for _, l := range strings.Split(d["runs"], "\n") {
		if l != "" && !had[l] {
			return true
		}
	}
	return false
}

var autorunWords = map[string]struct{ technique, noun, why string }{
	GroupPAM:        {"T1556.003", "login (PAM) rules", "PAM decides who may log in, and can run a program at every login. Attackers add lines here to let themselves in or to record passwords."},
	GroupSSHD:       {"T1098.004", "SSH server settings", "These settings decide who may log in over SSH and which programs the server runs. Attackers change them to get back in without leaving a key in the usual place."},
	GroupUdev:       {"T1546.017", "device rule that runs a program", "udev runs the programs in these rules as root when a device appears, including at every boot."},
	GroupMOTD:       {"T1546", "login message script", "These scripts run as root when someone logs in."},
	GroupPkgHook:    {"T1546.016", "package manager hook", "The package manager runs these commands as root when packages are updated or installed."},
	GroupCronScript: {"T1053.003", "scheduled script", "cron runs every script in this folder on a schedule, usually as root."},
	GroupSkel:       {"T1546.004", "startup file for new accounts", "Every new account gets a copy of this file, and its shell runs the copy at login."},
	GroupAtJob:      {"T1053.002", "one-time scheduled job (at)", "The at service runs this job once, later, as the account that queued it."},
	GroupSSHRC:      {"T1546", "SSH login script", "The SSH server runs this file every time someone logs in, before their shell starts. Few servers have one."},
	GroupModLoad:    {"T1547.006", "list of kernel modules to load", "The kernel modules named here are loaded at every boot, with full control of the machine."},
	GroupModprobe:   {"T1547.006", "kernel module settings", "These settings apply when a kernel module is loaded. An install or remove line in them runs a command as root in place of loading or unloading the module."},
}

// autorunCheck is the check that reports a file of the group.
func autorunCheck(group string) string {
	if group == GroupCronScript || group == GroupAtJob {
		return CheckCron
	}
	switch group {
	case GroupManifest:
		return CheckManifest
	case GroupCNI:
		return CheckPlugins
	}
	return CheckAutorun
}

// autorunFinding words the finding for a new, or with old changed, file of
// this sort. f already has its check, key and evidence.
func autorunFinding(it Item, old *Item, f *checks.Finding) bool {
	d := it.Data
	group := ""
	if it.Kind == KindFile {
		group = AutorunGroup(d["path"])
	}
	if group == "" {
		return false
	}
	w := autorunWords[group]
	delete(f.Evidence, "content")
	if d["content"] != "" {
		f.Evidence["lines"] = d["content"]
	}
	if slices.Contains(KubeGroups, group) {
		if old != nil {
			f.Evidence["previous_sha256"] = old.Data["sha256"]
		}
		kubeFileFinding(group, it, old, f)
		return true
	}
	f.Technique, f.Severity = w.technique, checks.Medium
	verb := "New"
	var before map[string]string
	if old != nil {
		verb, before = "Changed", old.Data
		f.Evidence["previous_sha256"] = before["sha256"]
	}
	f.Title = fmt.Sprintf("%s %s: %s", verb, w.noun, d["path"])
	f.Detail = w.why + " This file is different from the baseline. If you, a package update or your tools changed it, mark it as expected."
	// A new script or job in a schedule is as serious as a new cron line.
	high := old == nil && (group == GroupCronScript || group == GroupAtJob)
	// For PAM, SSH and modprobe, a new line of note is enough; elsewhere it is risky.
	switch {
	case (group == GroupPAM || group == GroupSSHD) && newRuns(d, before):
		high = true
		f.Detail += " It now has a line that runs a program or widens who may log in; check the lines marked in the evidence."
	case group == GroupModprobe && newRuns(d, before):
		high = true
		f.Detail += " It now has a line that runs a program other than the usual module tools; check the lines marked in the evidence."
	}
	if d["risky"] != "" && (old == nil || newRuns(d, before)) {
		high = true
		f.Detail += " A line in it looks like an attacker's (a download piped to a shell, a network redirection, a program in a temporary, home or hidden folder, or a login rule that lets anyone in): " + d["risky"]
	}
	if high {
		f.Severity = checks.High
	}
	return true
}

func autorunQuestion(d map[string]string) string {
	group := AutorunGroup(d["path"])
	if group == "" {
		return ""
	}
	if slices.Contains(KubeGroups, group) {
		return kubeFileQuestion(group, d)
	}
	q := fmt.Sprintf("%s in %s (owner %s). Is it expected?", strings.ToUpper(autorunWords[group].noun[:1])+autorunWords[group].noun[1:], d["path"], d["owner"])
	if d["risky"] != "" {
		q += " Look at this line: " + d["risky"]
	}
	return q
}

// fromSkel notes on each account's startup file that it is a plain copy of the
// system's own file for new accounts, which is itself watched.
func fromSkel(items []Item) {
	stock := map[string]string{} // file name -> sha256
	for _, it := range items {
		if d := it.Data; it.Kind == KindFile && AutorunGroup(d["path"]) == GroupSkel && d["risky"] == "" && d["cut"] == "" && len(d["sha256"]) == 64 {
			if n, err := strconv.Atoi(d["size"]); err != nil || n > maxStock {
				continue
			}
			stock[path.Base(d["path"])] = d["sha256"]
		}
	}
	for _, it := range items {
		d := it.Data
		if it.Kind != KindFile || AutorunGroup(d["path"]) == GroupSkel || !strings.HasPrefix(path.Base(d["path"]), ".") {
			continue
		}
		if h := stock[path.Base(d["path"])]; h != "" && h == d["sha256"] {
			d["same_as"] = "/etc/skel/" + path.Base(d["path"])
		}
	}
}

// StockCopy reports an unchanged copy of a startup file for new accounts that
// is already accepted in the host's stored baseline. A copy of one that is
// new, changed or waiting for a decision is reported like any other file, and
// so is one that looks like an attacker's. The first scan accepts such files
// on its own, so accepted also says whether that is enough for this copy.
func StockCopy(it Item, accepted func(id string) (Item, bool)) bool {
	if OnWindows(it) {
		return winOwnProgram(it)
	}
	src := it.Data["same_as"]
	if it.Kind != KindFile || src == "" || RiskyFileContent(it.Data["content"]) {
		return false
	}
	was, ok := accepted(Item{Kind: KindFile, Key: part(src)}.ID())
	return ok && was.Data["sha256"] == it.Data["sha256"]
}
