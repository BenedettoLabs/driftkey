package checks

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// winVars are the variables found in stored commands, with the value they have
// on nearly every host. Only the end of a path matters to the checks.
var winVars = strings.NewReplacer(
	"%systemroot%", `c:\windows`, "%windir%", `c:\windows`, `\systemroot\`, `c:\windows\`, "%systemdrive%", "c:",
	"%comspec%", `c:\windows\system32\cmd.exe`, "%programfiles%", `c:\program files`, "%programfiles(x86)%", `c:\program files (x86)`,
	"%programdata%", `c:\programdata`, "%allusersprofile%", `c:\programdata`, "%public%", `c:\users\public`,
	"%localappdata%", `c:\users\x\appdata\local`, "%appdata%", `c:\users\x\appdata\roaming`, "%userprofile%", `c:\users\x`,
	"%temp%", `c:\users\x\appdata\local\temp`, "%tmp%", `c:\users\x\appdata\local\temp`,
	"$env:temp", `c:\users\x\appdata\local\temp`, "$env:tmp", `c:\users\x\appdata\local\temp`, "$env:public", `c:\users\public`,
	"$env:appdata", `c:\users\x\appdata\roaming`, "$env:programdata", `c:\programdata`,
)

// winLower writes a path or command one way: small letters, backslashes,
// variables filled in, without the marks that split words to hide them.
func winLower(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, `\??\`), `\\?\`)
	return winVars.Replace(strings.NewReplacer("^", "", "`", "").Replace(s))
}

var winProgramEnd = regexp.MustCompile(`(?i)\.(exe|com|scr|bat|cmd|pif|vbs|vbe|js|jse|wsf|hta|ps1|dll|sys)(\s|,|"|$)`)

// winSplit gives the program of a command line and what follows it. Windows
// allows a path with spaces and no quotes.
func winSplit(cmd string) (program, args string) {
	cmd = strings.TrimSpace(cmd)
	if rest, ok := strings.CutPrefix(cmd, `"`); ok {
		program, args, _ = strings.Cut(rest, `"`)
		return program, strings.TrimSpace(args)
	}
	first, rest, _ := strings.Cut(cmd, " ")
	if strings.Contains(first, `\`) {
		if m := winProgramEnd.FindStringSubmatchIndex(cmd); m != nil {
			return cmd[:m[3]], strings.TrimSpace(cmd[m[3]:])
		}
	}
	return first, strings.TrimSpace(rest)
}

func winBase(p string) string {
	p = p[strings.LastIndexAny(p, `\/`)+1:]
	return strings.TrimSuffix(p, ".exe")
}

// winPlaces are folders that any program can write to and that no installed
// program lives in.
var winPlaces = regexp.MustCompile(`(?:^|[\s"'=(,;])(?:[a-z]:)?\\(?:` +
	`users\\public\\|users\\[^\\"']+\\appdata\\local\\temp\\|users\\[^\\"']+\\downloads\\|users\\default\\|` +
	`windows\\(?:temp|debug|tracing|tasks|help|fonts|system32\\tasks|system32\\spool\\drivers\\color)\\|` +
	`\$recycle\.bin\\|recycler\\|perflogs\\|temp\\|tmp\\|intel\\|programdata\\[^\\"'\s]+\.[a-z0-9]{2,4}(?:["'\s,;)]|$))`)

// winOddPlace reports a path in such a folder.
func winOddPlace(p string) bool { return winPlaces.MatchString(winLower(p)) }

var (
	winShells  = set("cmd", "powershell", "pwsh", "powershell_ise", "wscript", "cscript", "mshta")
	winLoaders = set("rundll32", "regsvr32", "msiexec", "installutil", "msbuild", "regasm", "regsvcs", "odbcconf", "forfiles", "pcalua", "conhost", "schtasks", "certutil", "bitsadmin", "python", "pythonw", "perl", "node", "java", "javaw", "bash", "curl")

	psEncoded  = regexp.MustCompile(`(?i)[\s"'][-/](?:e|ec|en[a-z]*)["']?\s+["']?([A-Za-z0-9+/=]{16,})`)
	psBase64   = regexp.MustCompile(`(?i)frombase64string`)
	psHidden   = regexp.MustCompile(`(?i)[\s"'][-/]w[a-z]*\s+["']?(?:hid|h\b|1\b)`)
	psFetch    = regexp.MustCompile(`(?i)\.download(?:string|file|data)|\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)\b|net\.webclient|net\.http\.httpclient|webrequest\]::create`)
	psSocket   = regexp.MustCompile(`(?i)net\.sockets\.(?:tcp|udp)client`)
	psRun      = regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b|scriptblock\]::create|reflection\.assembly\]::load`)
	psDisable  = regexp.MustCompile(`(?i)(?:set|add)-mppreference\s.*-(?:disable|exclusion)|amsiutils|amsiinitfailed`)
	remoteText = regexp.MustCompile(`(?i)(?:https?|ftp)://|\\\\[0-9a-z.-]+(?:@ssl)?(?:@\d+)?\\`)
)

// decodeEncoded gives the script in a -EncodedCommand argument, "" for none.
func decodeEncoded(cmd string) string {
	m := psEncoded.FindStringSubmatch(cmd)
	if m == nil {
		return ""
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m[1], "="))
	if err != nil || len(raw) < 4 {
		return ""
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// psRisk says what is wrong with PowerShell code or a command line that has
// some in it. bad is false when ordinary management tools do it too.
func psRisk(cmd string) (why string, bad bool) {
	plain := strings.NewReplacer("`", "", "^", "").Replace(cmd)
	code := decodeEncoded(plain)
	all := strings.ReplaceAll(strings.ReplaceAll(plain+"\n"+code, "'+'", ""), `"+"`, "")
	fetch, run := psFetch.MatchString(all), psRun.MatchString(all)
	switch {
	case psSocket.MatchString(all):
		return "it opens a network connection of its own, as a remote shell does", true
	case psDisable.MatchString(all):
		return "it turns off protection", true
	case fetch && run:
		return "it downloads code and runs it", true
	case fetch && (code != "" || psHidden.MatchString(all)):
		return "it downloads something and hides that", true
	case run && psBase64.MatchString(all):
		return "it unpacks hidden code and runs it", true
	case code != "":
		return "its code is encoded, so nobody reading the command can see what it does", false
	}
	return "", false
}

// winRisk says why a stored or running command looks like an attacker's, ""
// when it does not.
func winRisk(cmd string) string {
	low := winLower(cmd)
	program, args := winSplit(low)
	name := winBase(program)
	switch {
	case winPlaces.MatchString(program):
		return "it runs a program from a folder where any program can put files"
	case strings.HasPrefix(program, `\\`):
		return "it runs a program from another computer"
	}
	if strings.Contains(low, "powershell") || strings.Contains(low, "pwsh") {
		if why, _ := psRisk(cmd); why != "" {
			return why
		}
	}
	has := func(prog string) bool { return name == prog || winShells[name] && strings.Contains(args, prog) }
	switch {
	case has("mshta") && (remoteText.MatchString(args) || strings.Contains(args, "script:")),
		has("regsvr32") && (strings.Contains(args, "scrobj") || remoteText.MatchString(args)),
		has("rundll32") && (strings.Contains(args, "javascript:") || remoteText.MatchString(args)),
		has("msiexec") && remoteText.MatchString(args) && strings.Contains(args, "/q"):
		return "it runs code from the internet or another computer through a Windows program"
	case has("certutil") && (strings.Contains(args, "urlcache") || strings.Contains(args, "-decode") || strings.Contains(args, "/decode")),
		has("bitsadmin") && strings.Contains(args, "/transfer"):
		return "it uses a Windows program to download or unpack a file"
	case (winShells[name] || winLoaders[name]) && winHandsOver(args):
		return "it hands a file to " + name + " from a folder where any program can put files"
	}
	return ""
}

var (
	winOutput = regexp.MustCompile(`[0-9]?>>?\s*(?:"[^"]*"|\S+)`)
	winDelete = regexp.MustCompile(`\b(?:del|erase|rd|rmdir|remove-item|forfiles)\b[^&|;]*`)
	winCode   = regexp.MustCompile(`\\[^\\"'\s,;)]*\.(?:exe|dll|com|scr|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|psm1|csproj|py|jar|xml|sct|tmp|dat)\b`)
)

// winHandsOver reports code in one of the odd places among the arguments.
// Cleaning such a folder or writing a log to it is ordinary.
func winHandsOver(args string) bool {
	args = winDelete.ReplaceAllString(winOutput.ReplaceAllString(args, " "), " ")
	for _, m := range winPlaces.FindAllStringIndex(" "+args, -1) {
		path := args[m[0]:] // after the mark before the path
		if end := strings.IndexAny(path, `"' ,;)`); end >= 0 {
			path = path[:end]
		}
		if winCode.MatchString(path) {
			return true
		}
	}
	return false
}

// winSigned looks up what Windows said about the signatures of programs.
type winSigned map[string]collect.WinProgram

func signedPrograms(w *collect.Windows) winSigned {
	m := make(winSigned, len(w.Programs))
	for _, p := range w.Programs {
		m[winLower(p.Path)] = p
	}
	return m
}

// trusted reports a file with a valid signature.
func (m winSigned) trusted(path string) bool { return m[winLower(path)].Status == "Valid" }

// broken says that Windows looked at a file and found no signature it accepts.
// Other answers mean that it could not tell.
func broken(status string) bool {
	return status == "NotSigned" || status == "HashMismatch" || status == "NotTrusted"
}

var signerRe = regexp.MustCompile(`^CN="?([^,"]+)`)

func signerName(p collect.WinSignature) string {
	switch m := signerRe.FindStringSubmatch(p.Signer); {
	case p.Status == "":
		return ""
	case p.Status == "NotSigned":
		return "not signed"
	case p.Status != "Valid":
		return "bad signature (" + p.Status + ")"
	case m != nil:
		return m[1]
	}
	return "signed"
}

// SignerName says who signed a file, or that nobody validly did.
func SignerName(p collect.WinSignature) string { return signerName(p) }

// textHash stands for a long text in a key.
func textHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// WinRisk says why a command on a Windows host looks like an attacker's, ""
// when it does not.
func WinRisk(cmd string) string { return winRisk(cmd) }

// WinSplit gives the program of a Windows command line and the rest of it.
func WinSplit(cmd string) (program, args string) { return winSplit(cmd) }

// WinPath writes a path of a Windows host one way, for comparing.
func WinPath(p string) string { return winLower(p) }

var winInstalled = regexp.MustCompile(`^[a-z]:\\(?:windows|program files|program files \(x86\)|programdata\\microsoft\\windows defender)\\`)

// WinInstalled reports a path in a folder that only administrators and Windows
// itself can write to.
func WinInstalled(p string) bool {
	low := winLower(p)
	return winInstalled.MatchString(low) && !winPlaces.MatchString(low) && !strings.Contains(low, `\..\`)
}

// WinRunsOthers reports a program that runs what its arguments name, so its
// own place says nothing.
func WinRunsOthers(p string) bool { n := winBase(winLower(p)); return winShells[n] || winLoaders[n] }
