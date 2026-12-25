package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// A script has no program file of its own: /proc shows the interpreter, which
// is an ordinary one in /usr/bin. P2 therefore also looks at the script that a
// shell or interpreter was started with.

// runner says how an interpreter reads its options, to find the script after
// them. Each string is a set of option letters.
type runner struct {
	none     string          // the program is given another way: code, a module, standard input
	file     string          // the value is the script
	value    string          // takes a value, in the same word or the next
	attached string          // may take a value, only in the same word
	long     map[string]byte // long options: 'n', 'f' or 'v', as above
	shell    bool            // "+x" is an option too, and "-o" always takes the next word
}

var (
	shellRunner  = runner{none: "cs", value: "oO", shell: true, long: map[string]byte{"rcfile": 'f', "init-file": 'f', "norc": 0, "noprofile": 0, "login": 0, "posix": 0, "command": 'n'}}
	pythonRunner = runner{none: "cm", value: "WX", long: map[string]byte{"check-hash-based-pycs": 'v'}}
	perlRunner   = runner{none: "eE", value: "I", attached: "MmxiCdDFV"}
	rubyRunner   = runner{none: "e", value: "IrCEX", attached: "FKTWxi"}
	phpRunner    = runner{none: "rRBE", file: "fF", value: "cdzSt", long: map[string]byte{"run": 'n', "file": 'f', "define": 'v', "php-ini": 'v', "server": 'v', "docroot": 'v'}}
	luaRunner    = runner{none: "e", value: "l", attached: "jObW"}
	nodeRunner   = runner{none: "ep", value: "rC", long: map[string]byte{"eval": 'n', "print": 'n', "run": 'n', "require": 'v', "import": 'v', "loader": 'v',
		"experimental-loader": 'v', "conditions": 'v', "title": 'v', "env-file": 'v', "input-type": 'v', "inspect-port": 'v', "watch-path": 'v'}}

	runners = map[string]runner{
		"python": pythonRunner, "python3": pythonRunner, "perl": perlRunner, "ruby": rubyRunner, "php": phpRunner,
		"lua": luaRunner, "luajit": luaRunner, "node": nodeRunner, "tclsh": {long: map[string]byte{"encoding": 'v'}},
	}
)

func init() {
	for name := range shells {
		if name != "busybox" {
			runners[name] = shellRunner
		}
	}
}

// runnerName is programName for shells and script languages, with those that
// the other checks do not look for.
func runnerName(s string) string {
	if o, ok := otherNames[s]; ok {
		s = o
	}
	if v, ok := strings.CutPrefix(s, "node"); ok && (v == "" || versionRe.MatchString(v)) {
		return "node"
	}
	if v, ok := strings.CutPrefix(s, "pypy"); ok && (v == "" || versionRe.MatchString(v)) {
		return "python3"
	}
	if s = programName(s); s == "busybox" {
		return s
	}
	if _, ok := runners[s]; ok {
		return s
	}
	return ""
}

// interpreterOf names the shell or script language a process is, "" for any
// other program. The program file decides when it is known.
func interpreterOf(p collect.Process) string {
	name := ""
	if p.Exe != "" {
		name = runnerName(path.Base(trimDeleted(p.Exe)))
	} else if name = runnerName(p.Comm); name == "" {
		// A script started by its own path shows its own name.
		if f := strings.Fields(p.Cmdline); len(f) > 0 {
			name = runnerName(strings.TrimPrefix(path.Base(f[0]), "-"))
		}
	}
	if name == "busybox" {
		return runnerName(busyboxApplet(p.Cmdline))
	}
	return name
}

// scriptWord finds the script among the words after the interpreter's name.
// It reads options more closely than scriptOf, whose answers P3 rates by.
func scriptWord(words []string, r runner) string {
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			if i+1 < len(words) {
				return words[i+1]
			}
			return ""
		}
		if w == "-" {
			return ""
		}
		if !strings.HasPrefix(w, "-") && !(r.shell && strings.HasPrefix(w, "+")) {
			return w
		}
		name, val, joined := strings.Cut(strings.TrimLeft(w, "-"), "=")
		kind, known := r.long[name]
		if known || strings.HasPrefix(w, "--") {
			switch kind {
			case 'n':
				return ""
			case 'f':
				if joined {
					return val
				}
				if i+1 < len(words) {
					return words[i+1]
				}
				return ""
			case 'v':
				if !joined {
					i++
				}
			}
			continue
		}
	letters:
		for j := 1; j < len(w); j++ {
			rest := w[j+1:]
			switch c := w[j]; {
			case strings.IndexByte(r.none, c) >= 0:
				return ""
			case strings.IndexByte(r.file, c) >= 0:
				if rest != "" {
					return rest
				}
				if i+1 < len(words) {
					return words[i+1]
				}
				return ""
			case strings.IndexByte(r.value, c) >= 0:
				if r.shell {
					i++
					continue
				}
				if rest == "" {
					i++
				}
				break letters
			case strings.IndexByte(r.attached, c) >= 0:
				break letters
			}
		}
	}
	return ""
}

// runningScript is the full path of the script a shell or interpreter was
// started with, "" when there is none or it cannot be told. guessed says that
// the command line has a relative path: it is read from the folder the process
// is in now, which may not be the one it was started in.
func runningScript(p collect.Process) (language, script string, guessed bool) {
	if len(p.Args) > 0 {
		language, script, guessed = scriptAmong(p, p.Args)
		if unusualPlace(script) != "" {
			return language, script, guessed
		}
	}
	// A program can write its whole command line into one argument, so the
	// words of the line count too when the arguments say nothing.
	l, s, g := scriptAmong(p, strings.Fields(p.Cmdline))
	if script == "" || unusualPlace(s) != "" {
		return l, s, g
	}
	return language, script, guessed
}

// scriptAmong is runningScript for the arguments f.
func scriptAmong(p collect.Process, f []string) (language, script string, guessed bool) {
	language = interpreterOf(p)
	r, ok := runners[language]
	if !ok || len(f) < 2 {
		return "", "", false
	}
	own := runnerName(strings.TrimPrefix(path.Base(f[0]), "-"))
	words := f[1:]
	if own == "busybox" {
		words = f[2:]
	}
	if language == "node" && len(words) > 1 && words[0] == "inspect" {
		words = words[1:]
	}
	script = scriptWord(words, r)
	switch {
	case script == "":
		return "", "", false
	case strings.HasPrefix(script, "/"):
		return language, placePath(script), false
	case own == "" || !strings.HasPrefix(p.Cwd, "/"):
		// A program that rewrote its command line, such as "npm run start",
		// has no script in it.
		return "", "", false
	}
	return language, placePath(path.Join(trimDeleted(p.Cwd), script)), !hasHiddenComponent(path.Clean(script))
}

// placePath cleans a path and undoes the usual second names of the temporary
// folders.
func placePath(p string) string {
	p = path.Clean(p)
	if rest, ok := strings.CutPrefix(p, "/var/run/"); ok {
		p = "/run/" + rest
	}
	if rest, ok := strings.CutPrefix(p, "/run/shm/"); ok {
		p = "/dev/shm/" + rest
	}
	return p
}

// scriptFolders are, besides toolFolders, the hidden folders in a home folder
// where developer tools keep scripts.
var scriptFolders = []string{
	".nvm/", ".pyenv/", ".rbenv/", ".cargo/", ".rustup/", ".npm/", ".yarn/", ".asdf/", ".sdkman/", ".oh-my-zsh/",
	".cache/pip/", ".cache/uv/", ".cache/pre-commit/", ".cache/pypoetry/", ".cache/node/", ".virtualenvs/",
	".local/share/virtualenvs/", ".ansible/tmp/ansible-tmp-",
}

// buildScripts are the hidden folders of a web application that its scripts
// are started from.
var buildScripts = []string{"/node_modules/.bin/", "/.output/server/", "/.next/standalone/"}

// developerScript reports a script in a folder of a developer tool, a virtual
// environment or an application's build.
func developerScript(p string) bool {
	if developerTool(p) {
		return true
	}
	if underAny(p, tempPlaces...) {
		return false
	}
	if before, after, ok := strings.Cut(p, "/.venv/"); ok && !hasHiddenComponent(before) && !hasHiddenComponent(after) {
		return true
	}
	// Tools install applications too, so the build folders may be inside
	// their folders.
	plain := p
	for _, d := range buildScripts {
		plain = strings.Replace(plain, d, "/", 1)
	}
	if plain != p && (!hasHiddenComponent(plain) || developerTool(plain)) {
		return true
	}
	rest, ok := belowHome(plain)
	if !ok {
		return false
	}
	for _, d := range scriptFolders {
		if after, found := strings.CutPrefix(rest, d); found && !hasHiddenComponent(after) {
			return true
		}
	}
	return false
}

// userLocal reports a script in a user's ~/.local, where tools installed
// without root go.
func userLocal(p string) bool {
	rest, ok := belowHome(p)
	after, found := strings.CutPrefix(rest, ".local/")
	return ok && found && !hasHiddenComponent(after)
}

// knownTempScript matches the names that rpm gives a package's own scripts and
// Jenkins gives a build step.
var knownTempScript = regexp.MustCompile(`^(/var/tmp/rpm-tmp\.[A-Za-z0-9]{6}|/tmp/jenkins[0-9]+\.sh)$`)

// scriptFinding reports a shell or interpreter that runs a script from a
// temporary or hidden place. programReported says that P2 already reports the
// interpreter itself.
func scriptFinding(p collect.Process, programReported bool) (Finding, bool) {
	language, script, guessed := runningScript(p)
	why := unusualPlace(script)
	if why == "" {
		return Finding{}, false
	}
	sev := High
	detail := "The program is an ordinary interpreter (" + language + "), but the script it runs lives in " + why + ". " +
		"Attackers keep scripts there because it needs no special permissions and is easy to overlook, and the process list only shows the interpreter. Read the script."
	switch {
	case developerScript(script):
		if programReported {
			return Finding{}, false // one finding is enough for a tool that brings its own interpreter
		}
		sev = Low
		detail = "The script this " + language + " process runs lives in a hidden folder that developer tools, virtual environments and web application builds use. " +
			"Check that the account's owner installed it: an attacker can hide in the same place."
	case userLocal(script):
		sev = Medium
		detail = "The script this " + language + " process runs is in a user's own ~/.local, where tools installed without root go. " +
			"Check that the account's owner installed it: attackers use this folder to stay unnoticed."
	case selfUnpacked(script) || knownTempScript.MatchString(script):
		sev = Medium
		detail = "The script this " + language + " process runs has a name that self-contained apps (AppImage), package installations (rpm) or Jenkins builds use in a temporary directory. " +
			"Check that one of these was running: an attacker can use the same names."
	case guessed:
		sev = Medium
		detail += " It was started with a relative path, so Driftkey worked out the place from the folder the process is in now. If the process changed folders, the script is elsewhere."
	}
	ev := evidence(p)
	ev["script"] = script
	return Finding{
		CheckID: hiddenLocation{}.ID(), Technique: hiddenLocation{}.Technique(), Severity: sev,
		Title:    language + " is running a script from an unusual location: " + short(script),
		Detail:   detail,
		Evidence: ev,
		// A program's key has a path, which starts with "/", after "P2:".
		Key: "P2:script:" + commandKey(script),
	}, true
}
