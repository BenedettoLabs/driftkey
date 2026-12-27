package remedy

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

// The guides of Windows hosts. Their commands are for Windows PowerShell, with
// the rules of commands.go in its terms:
//   - text from the host is only ever a single-quoted string;
//   - it goes to cmdlets by -LiteralPath or -eq, never to another program,
//     since PowerShell does not keep a double quote in an argument whole;
//   - what a command prints loses its control characters;
//   - copies go to a folder that only administrators can open, under names that
//     Windows does not run.

const winSaveDir = `C:\Windows\driftkey-evidence`

const winNote = "Run these commands in Windows PowerShell, opened with \"Run as administrator\"."

// psQuotes are all the characters that end a single-quoted string: PowerShell
// takes the curly ones for the straight one.
var psQuotes = strings.NewReplacer("'", "''", "\u2018", "\u2018\u2018", "\u2019", "\u2019\u2019", "\u201a", "\u201a\u201a", "\u201b", "\u201b\u201b")

// psQuote makes one string of PowerShell from text.
func psQuote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, s)
	return "'" + psQuotes.Replace(s) + "'"
}

func winShow(cmd string) string {
	return cmd + ` | Out-String -Stream -Width 300 | ForEach-Object { $_ -replace '\p{C}', '?' }`
}

const winMakeDir = "$d = '" + winSaveDir + "'; $t = Get-Date -Format yyyyMMdd-HHmmss; $null = New-Item -ItemType Directory -Force $d; $null = icacls $d /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'; "

var winPlainName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// winSaved is the place for a copy of p. It has the time, so a file that an
// attacker puts back does not meet the one that was moved there before.
func winSaved(kind, p string) string {
	sum := sha256.Sum256([]byte(p))
	name := winPlainName.ReplaceAllString(p[strings.LastIndexByte(p, '\\')+1:], "_")
	if len(name) > 60 {
		name = name[:60]
	}
	return `($d + '\` + kind + "-" + hex.EncodeToString(sum[:4]) + `-' + $t + '-` + name + `.saved')`
}

func winKeep(p string) Step {
	return Step{Text: "Keep a copy as evidence.", Command: winMakeDir + "Copy-Item -LiteralPath " + psQuote(p) + " -Destination " + winSaved("copy", p)}
}

func winMove(p, text string) Step {
	return Step{Text: text, Command: winMakeDir + "Move-Item -LiteralPath " + psQuote(p) + " -Destination " + winSaved("removed", p)}
}

var winPath = regexp.MustCompile(`^[A-Za-z]:\\[^"<>|?*]+$`)

// winMoveNamed moves a program that a command line names, unless it is one
// that Windows or installed software needs.
func winMoveNamed(p string) Step {
	if !winPath.MatchString(p) || checks.WinInstalled(p) || strings.Contains(p, `\..`) {
		return Step{Text: "It names " + p + ". Do not move that away before you know what it is: the name can be a trick to make you remove a file the host needs."}
	}
	return winMove(p, "Move the program it starts out of the way.")
}

func winProc(pid string) string {
	return winShow("Get-CimInstance Win32_Process -Filter 'ProcessId=" + pid + "' | Format-List Name, ProcessId, ParentProcessId, CreationDate, ExecutablePath, CommandLine")
}

func winSeeFile(p string) string {
	return winShow("Get-Item -Force -LiteralPath " + psQuote(p) + " | Format-List FullName, Length, CreationTime, LastWriteTime; Get-AuthenticodeSignature -LiteralPath " + psQuote(p) + " | Format-List Status, SignerCertificate; Get-FileHash -LiteralPath " + psQuote(p) + " | Format-List Hash")
}

const winLogons = "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} -MaxEvents 300 | ForEach-Object { '{0} {1} type={2} user={3} from={4}' -f $_.TimeCreated, $_.Id, $(if ($_.Id -eq 4624) { $_.Properties[8].Value } else { $_.Properties[10].Value }), $_.Properties[5].Value, $(if ($_.Id -eq 4624) { $_.Properties[18].Value } else { $_.Properties[19].Value }) }"

var winSID = regexp.MustCompile(`^S-1-[0-9-]{1,180}$`)

func winStop(pid, text string) Step {
	if pid == "" || len(pid) < 3 { // 0 and 4 are Windows itself
		return Step{Text: text + " Find its number first: it is not the one that was seen."}
	}
	return Step{Text: text + " Check first that the number still belongs to it.", Command: "Stop-Process -Id " + pid + " -Confirm"}
}

// windowsGuide is the guide for a finding on a Windows host.
func windowsGuide(f checks.Finding) *Guide {
	g := winGuideFor(f)
	if g == nil {
		return nil
	}
	g.Note = strings.TrimSpace(g.Note + " " + winNote)
	for _, s := range append(append([]Step{}, g.Investigate...), g.Contain...) {
		if strings.Contains(s.Command, winSaveDir) {
			g.Note += " Copies go to " + winSaveDir + ", which only administrators can open. Do not run anything in it."
			break
		}
	}
	return g
}

func winGuideFor(f checks.Finding) *Guide {
	e := f.Evidence
	pid := winDigits(e["pid"])
	see := Step{Text: "See the full command line, its parent and when it started.", Command: winProc(pid)}
	if pid == "" {
		see = Step{Text: "Find the process in the Task Manager, on the Details page."}
	}
	parent := see
	if p := winDigits(e["parent_pid"]); p != "" {
		parent = Step{Text: "See the program that started it.", Command: winProc(p)}
	}
	who := Step{Text: "See who logged on lately, and from where.", Command: winShow(winLogons)}
	if e["put_back"] != "" {
		return &Guide{
			Investigate: []Step{{Text: "Ask whether you or a colleague put it back. The earlier scans show what it was changed to, and when."}, who},
			Contain:     []Step{{Text: "Do not remove it: it is what was accepted before. If nobody can explain the change, treat it as an attack that covered its tracks, and look at what else changed at that time."}},
			Verify:      "Mark it as expected once you know who put it back.",
		}
	}
	switch f.CheckID {
	case "W1", "W2", "X1":
		g := &Guide{Verify: "Rescan the host: the program should no longer run.", Note: evidenceNote}
		if pid != "" {
			g.Investigate = append(g.Investigate, see)
		}
		g.Investigate = append(g.Investigate, Step{Text: "See when the file appeared and who signed it. Its hash can be looked up at a service such as VirusTotal.", Command: winSeeFile(e["exe"])})
		g.Contain = append(g.Contain, winKeep(e["exe"]))
		if pid != "" {
			g.Contain = append(g.Contain, winStop(pid, "Stop the program."))
		} else {
			g.Contain = append(g.Contain, Step{Text: "Stop the program in the Task Manager, if it is not yours."})
		}
		if !checks.WinInstalled(e["exe"]) {
			g.Contain = append(g.Contain, winMove(e["exe"], "Move the file away, so it cannot start again."))
		}
		g.Contain = append(g.Contain, Step{Text: "Look at this host's other alerts for a task, service or logon entry that would bring it back."})
		return g
	case "W3":
		return &Guide{
			Investigate: []Step{see, parent,
				{Text: "Look for recently changed files in the web folder (adjust the path).", Command: winShow(`Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -Recurse -File -Force | Where-Object LastWriteTime -gt (Get-Date).AddDays(-7) | Format-Table LastWriteTime, FullName`)},
				{Text: "Check the server's access log around the time it started, or for an Office program the document that was open."}},
			Contain: []Step{winStop(pid, "Stop the command program."),
				{Text: "Move a planted page out of the web folder, and update the application that let it in. If it came from a document, keep that file and delete the email it came with for everyone."}},
			Verify: "Rescan the host and watch the server's log for further requests to the page.",
			Note:   evidenceNote,
		}
	case "W4", "W14":
		g := &Guide{
			Investigate: []Step{see, {Text: "See where it connects.", Command: winShow("Get-NetTCPConnection | Where-Object OwningProcess -eq " + orZero(pid) + " | Format-Table State, LocalAddress, LocalPort, RemoteAddress, RemotePort")},
				{Text: "Read what PowerShell ran lately, if Windows recorded it.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104} -MaxEvents 20 | Format-List TimeCreated, Message")}, who},
			Contain: []Step{winStop(pid, "Stop the program."), {Text: "Block the address it talked to at your firewall. Make sure it is not the one you connect from."},
				{Text: "Treat the account it ran as compromised: change its password, and review what else it did."}},
			Verify: "Rescan the host. Someone may have had a live session, so look at its other alerts too.",
			Note:   evidenceNote,
		}
		if e["decoded"] != "" {
			g.Investigate = append(g.Investigate, Step{Text: "The evidence of this alert holds the decoded text of the command. Read it before anything else, and do not run it."})
		}
		return g
	case "W5":
		name := psQuote(e["name"])
		kind := "CommandLineEventConsumer"
		if e["kind"] == "ActiveScriptEventConsumer" {
			kind = e["kind"]
		}
		space := "root/subscription"
		if e["namespace"] == "root/default" {
			space = e["namespace"]
		}
		ns := "-Namespace " + space + " -ClassName "
		return &Guide{
			Investigate: []Step{
				{Text: "See what it runs.", Command: winShow("Get-CimInstance " + ns + kind + " | Where-Object Name -eq " + name + " | Format-List *")},
				{Text: "See what triggers it.", Command: winShow("Get-CimInstance " + ns + "__FilterToConsumerBinding | Format-List Filter, Consumer; Get-CimInstance " + ns + "__EventFilter | Format-List Name, Query")}},
			Contain: []Step{
				{Text: "Save all entries of this kind first.", Command: winMakeDir + "Get-CimInstance " + ns + kind + " | Export-Clixml -LiteralPath ($d + '\\wmi-consumers-' + $t + '.xml')"},
				{Text: "Remove the link between the trigger and the command, then the command. PowerShell asks before each.",
					Command: "Get-CimInstance " + ns + "__FilterToConsumerBinding | Where-Object { $_.Consumer.Name -eq " + name + " } | Remove-CimInstance -Confirm; Get-CimInstance " + ns + kind + " | Where-Object Name -eq " + name + " | Remove-CimInstance -Confirm"},
				{Text: "Find and remove the program or script that it ran."}},
			Verify: "Rescan the host: the entry should be gone.",
			Note:   evidenceNote,
		}
	case "W6", "S1":
		task := e["task"]
		if task == "" {
			task = e["source"]
		}
		pick := "Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -eq " + psQuote(task) + " }"
		program, _ := checks.WinSplit(e["command"])
		g := &Guide{
			Investigate: []Step{
				{Text: "See what the task runs, as whom and when.", Command: winShow(pick + " | ForEach-Object { $_ | Format-List TaskPath, TaskName, State, Author, Date; $_.Actions | Format-List *; $_.Triggers | Format-List *; $_.Principal | Format-List UserId, RunLevel; $_ | Get-ScheduledTaskInfo | Format-List LastRunTime, NextRunTime }")},
				{Text: "Ask the people who look after this host whether a program of theirs made it."}},
			Contain: []Step{
				{Text: "Save the task.", Command: winMakeDir + pick + " | Export-ScheduledTask | Set-Content -LiteralPath " + winSaved("task", task)},
				{Text: "Turn it off. This can be undone with Enable-ScheduledTask.", Command: pick + " | Disable-ScheduledTask"}},
			Verify: "Rescan the host: the task should be gone.",
		}
		if strings.Contains(program, `\`) {
			g.Investigate = append(g.Investigate, Step{Text: "Look at the program it starts.", Command: winSeeFile(program)})
			if f.CheckID == "W6" {
				g.Contain = append(g.Contain, winMoveNamed(program))
			}
		}
		g.Contain = append(g.Contain, Step{Text: "Once you are sure, delete it. The saved copy can bring it back.", Command: pick + " | Unregister-ScheduledTask -Confirm"})
		return g
	case "W7", "S2":
		name := e["service"]
		if name == "" {
			name = e["name"]
		}
		pick := "Get-Service | Where-Object Name -eq " + psQuote(name)
		reg := psQuote(`HKLM:\SYSTEM\CurrentControlSet\Services\` + name)
		return &Guide{
			Investigate: []Step{
				{Text: "See its program, account and state.", Command: winShow("Get-CimInstance Win32_Service | Where-Object Name -eq " + psQuote(name) + " | Format-List Name, DisplayName, State, StartMode, StartName, PathName, ProcessId")},
				{Text: "See when services were added lately.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 30 | Format-List TimeCreated, Message")}},
			Contain: []Step{
				{Text: "Save its settings.", Command: winMakeDir + "Get-ChildItem -LiteralPath " + reg + " -Recurse | Out-String | Set-Content -LiteralPath " + winSaved("service", name) + "; Get-ItemProperty -LiteralPath " + reg + " | Out-String | Add-Content -LiteralPath " + winSaved("service", name)},
				{Text: "If it is not yours, stop it and keep it from starting. Do not do this to a service of Windows that was changed: put its program back to what it was, which the earlier scan shows.", Command: pick + " | ForEach-Object { Set-Service -InputObject $_ -StartupType Disabled -Confirm; Stop-Service -InputObject $_ -Confirm }"},
				{Text: "Then look at the program or library it ran, and move it away if it is not part of Windows or of software you know."}},
			Verify: "Rescan the host: the service should be gone, or be as it was.",
			Note:   evidenceNote,
		}
	case "W8", "S4":
		if e["key"] == "" && !strings.HasPrefix(e["path"], "HKEY_") {
			p := e["path"]
			return &Guide{
				Investigate: []Step{{Text: "Read the file. Do not open it with a double click, which would run it.", Command: winShow("Get-Content -LiteralPath " + psQuote(p) + " -TotalCount 100")}, {Text: "See when it appeared.", Command: winSeeFile(p)}},
				Contain:     []Step{winMove(p, "Move it out of the startup folder.")},
				Verify:      "Rescan the host: the file should be gone.",
			}
		}
		key := e["key"]
		if key == "" {
			key = strings.TrimSuffix(e["path"], `\`+e["name"])
		}
		reg := psQuote("Registry::" + key)
		return &Guide{
			Investigate: []Step{{Text: "See the entries that start at logon in this place.", Command: winShow("Get-ItemProperty -LiteralPath " + reg)}},
			Contain: []Step{
				{Text: "Save them.", Command: winMakeDir + "Get-ItemProperty -LiteralPath " + reg + " | Out-String | Set-Content -LiteralPath " + winSaved("run", key)},
				{Text: "Remove the entry.", Command: "(Get-Item -LiteralPath " + reg + ").OpenSubKey('', $true).DeleteValue(" + psQuote(e["name"]) + ")"},
				{Text: "Find the program it started and check that too."}},
			Verify: "Rescan the host: the entry should be gone.",
		}
	case "W9":
		key := psQuote("Registry::" + e["key"])
		fix := Step{Text: "Remove the setting.", Command: "(Get-Item -LiteralPath " + key + ").OpenSubKey('', $true).DeleteValue(" + psQuote(e["name"]) + ")"}
		def := map[string]string{"shell": "explorer.exe", "userinit": `C:\Windows\system32\userinit.exe,`, "appinit_dlls": ""}
		if v, ok := def[strings.ToLower(e["name"])]; ok {
			fix = Step{Text: "Put back the value that Windows comes with. Keep your session open and test a second logon: a wrong value here locks everyone out.", Command: "Set-ItemProperty -LiteralPath " + key + " -Name " + psQuote(e["name"]) + " -Value " + psQuote(v)}
		}
		return &Guide{
			Investigate: []Step{{Text: "See the setting.", Command: winShow("Get-ItemProperty -LiteralPath " + key)}, who},
			Contain:     []Step{{Text: "Note the value: the evidence of this alert has it too."}, fix, {Text: "Find the program it named. If the setting replaced a program of the logon screen, treat the host as taken over."}},
			Verify:      "Rescan the host: the setting should be back to normal.",
			Note:        evidenceNote,
		}
	case "W10":
		g := &Guide{
			Investigate: []Step{
				{Text: "See the state of Defender.", Command: winShow("Get-MpComputerStatus | Format-List AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected; Get-MpPreference | Format-List Exclusion*, Disable*")},
				{Text: "See when its settings changed, and what it found.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=5001,5007,1116,1117} -MaxEvents 50 | Format-List TimeCreated, Message")},
				{Text: "Ask whether a policy of yours sets this."}},
			Verify: "Rescan the host.",
		}
		switch kind := e["kind"]; {
		case kind == "Path" || kind == "Extension" || kind == "Process":
			g.Contain = []Step{{Text: "Remove the exception. If a program needs one, make it for that program's own folder only.", Command: "Remove-MpPreference -Exclusion" + kind + " " + psQuote(e["exclusion"])}}
		default:
			g.Contain = []Step{{Text: "Turn real-time protection on.", Command: "Set-MpPreference -DisableRealtimeMonitoring $false"}}
		}
		g.Contain = append(g.Contain, Step{Text: "Then let Defender look at the whole computer. This can take hours.", Command: "Start-MpScan -ScanType FullScan -AsJob"})
		return g
	case "W11":
		return &Guide{
			Investigate: []Step{
				{Text: "See who erased which log, and when.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} -ErrorAction SilentlyContinue | Format-List TimeCreated, Message; Get-WinEvent -FilterHashtable @{LogName='System';Id=104} -ErrorAction SilentlyContinue | Format-List TimeCreated, Message")},
				{Text: "Ask that person. If the time is that of the installation, it belongs to it."}, who,
				{Text: "If the logs are also sent elsewhere, read there what happened before."}},
			Contain: []Step{{Text: "If nobody can explain it, treat the account as taken over: change its password and look at everything that changed since."}},
			Verify:  "This stays on record until you mark it as expected.",
			Note:    evidenceNote,
		}
	case "W12":
		return &Guide{
			Investigate: []Step{who, {Text: "Ask the person whether they were trying to log on at that time."}},
			Contain: []Step{
				{Text: "If not, block the address " + e["address"] + " at your firewall. Make sure it is not the one you connect from."},
				{Text: "Change the account's password, and end its sessions."},
				{Text: "Do not leave remote desktop or file sharing open to the internet: put them behind a VPN, and lock accounts after a few wrong passwords."}},
			Verify: "This stays on record until you mark it as expected. Look at what else changed on the host after the logon.",
			Note:   evidenceNote,
		}
	case "W13", "S6":
		name := e["driver"]
		if name == "" {
			name = e["name"]
		}
		return &Guide{
			Investigate: []Step{
				{Text: "See the driver.", Command: winShow("Get-CimInstance Win32_SystemDriver | Where-Object Name -eq " + psQuote(name) + " | Format-List *")},
				{Text: "See its file and who signed it. Its hash can be looked up at a service such as VirusTotal.", Command: winSeeFile(e["path"])},
				{Text: "Find out which hardware or program it belongs to."}},
			Contain: []Step{
				winKeep(e["path"]),
				{Text: "If it is not yours, plan a restart. Save this name, turn the driver off in its registry key (set Start to 4 under HKLM\\SYSTEM\\CurrentControlSet\\Services) and restart. Do not do this to a driver of your disk or of Windows: the host may not start again."},
				{Text: "A harmful driver can hide anything on the host, so the safe way out is to set it up anew."}},
			Verify: "Rescan the host after the restart: the driver should not be running.",
			Note:   evidenceNote,
		}
	case "S3":
		p := e["file"]
		return &Guide{
			Investigate: []Step{
				{Text: "List the keys in the file. The key in question is " + e["fingerprint"] + ".", Command: winShow("ssh-keygen -lf " + winArg(p))},
				{Text: "Look for logins that used a key.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='OpenSSH/Operational'} -MaxEvents 1000 | Where-Object Message -like '*Accepted publickey*' | Format-List TimeCreated, Message")}},
			Contain: []Step{winKeep(p), {Text: "Delete the key's line in the file " + p + " with an editor opened as administrator, and leave the other lines."},
				{Text: "Removing a key does not close a session that is open: end those you do not know in the Task Manager."}},
			Verify: "Rescan the host: the key should no longer be listed.",
			Note:   "Make sure the key is not the one you log in with, and keep a second session open until you have logged in again.",
		}
	case "N1":
		port := winDigits(e["port"])
		if port == "" || strings.Contains(e["port"], " ") {
			port = "0"
		}
		list := "Get-NetTCPConnection -State Listen"
		if e["proto"] == "udp" {
			list = "Get-NetUDPEndpoint"
		}
		if port != "0" {
			list += " | Where-Object LocalPort -eq " + port
		}
		return &Guide{
			Investigate: []Step{
				{Text: "See which program holds the port.", Command: winShow(list + " | ForEach-Object { $p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $_.OwningProcess); [pscustomobject]@{ Address = $_.LocalAddress; Port = $_.LocalPort; Id = $p.ProcessId; Program = $p.ExecutablePath; Command = $p.CommandLine } } | Format-List")},
				{Text: "Ask the people who look after this host whether they installed it."}},
			Contain: []Step{
				{Text: "If it is not yours, stop the service or program that opened it. Its own alert, or the list of services, shows what starts it."},
				{Text: "If it has to stay but not for everyone, limit it in the Windows firewall."}},
			Verify: "Rescan the host: the port should be closed.",
		}
	case "A1":
		name, sid := e["name"], e["sid"]
		if e["member_of"] != "" {
			return &Guide{
				Investigate: []Step{{Text: "See all administrators.", Command: winShow("Get-LocalGroupMember -SID S-1-5-32-544")},
					{Text: "See who added it, if Windows recorded it.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4732} -MaxEvents 30 | Format-List TimeCreated, Message")}},
				Contain: []Step{{Text: "Take it out of the group. Check first that another administrator can still log on.", Command: "Remove-LocalGroupMember -SID S-1-5-32-544 -Member " + psQuote(name) + " -Confirm"}},
				Verify:  "Rescan the host: it should no longer be an administrator.",
			}
		}
		pick := "Get-LocalUser | Where-Object Name -eq " + psQuote(name)
		if winSID.MatchString(sid) {
			pick = "Get-LocalUser -SID " + sid
		}
		return &Guide{
			Investigate: []Step{{Text: "See the account.", Command: winShow(pick + " | Format-List *")},
				{Text: "See who made or enabled it, if Windows recorded it.", Command: winShow("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720,4722} -MaxEvents 30 | Format-List TimeCreated, Message")}, who},
			Contain: []Step{
				{Text: "Turn the account off. This can be undone with Enable-LocalUser. Check first that it is not the one you log on with.", Command: pick + " | Disable-LocalUser -Confirm"},
				{Text: "That does not end a session that is open: see who is logged on, and log them off with logoff and the number shown.", Command: "query user"}},
			Verify: "Rescan the host: the account should be disabled or gone.",
		}
	}
	return nil
}

// winArg is a path for another program. One with a double quote, which no path
// on Windows can have, is left out.
func winArg(p string) string {
	if strings.ContainsAny(p, "\"\u201c\u201d\u201e") || strings.HasPrefix(p, "-") {
		return "PATH"
	}
	return psQuote(p)
}

// winDigits is a number, "" when the text is not one.
func winDigits(s string) string {
	if d := digits(s); d != "PID" {
		return d
	}
	return ""
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}
