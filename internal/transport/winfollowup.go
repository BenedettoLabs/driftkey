package transport

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The follow-up checks of Windows hosts. They keep the rules of winscripts.go.
// The argument is validated here and sent as -EncodedArguments, never as a part
// of the script, and the scripts only compare it or pass it to -LiteralPath.

// ArgTask is the full path of a scheduled task on Windows.
const ArgTask = "task"

var errNotWindows = errors.New("this check is for Windows hosts")

// winCommand is what a Command runs on a Windows host.
type winCommand struct {
	script WindowsScript
	arg    string
}

// winFollowPrelude is a short winPrelude, since the argument has to fit on the
// command line too. $a is the argument, and D writes a time that people read.
const winFollowPrelude = `$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue';$n=0;$a=[string]$args[0];` +
	`function E($v){$s=[string]$v;if($s.Length -gt 4096){$s=$s.Substring(0,4096)};` +
	`if($s -cmatch '[^ -~]'){-join($s.ToCharArray()|ForEach-Object{'\u{0:x4}' -f [int]$_})}else{$s.Replace('\','\u005c')}};` +
	`function W{$script:n++;@(foreach($x in $args){E $x}) -join [string][char]9};` +
	`function D($d){if($d){([datetime]$d).ToUniversalTime().ToString('u')}};`

// winPlain defines P, which says why a path is not read, or nothing. It walks
// down from the drive, so that no step follows a link: that could lead to
// another machine. (0x441400 is winLocal's 0x441000 and a reparse point.)
const winPlain = `function P($f){$q=$f.Substring(0,2);if(!(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'|Where-Object DeviceID -eq $q)){return 'not on a disk of this computer'};` +
	`foreach($s in $f.Substring(3).Split('\')){$q+='\'+$s;$script:i=Get-Item -LiteralPath $q -Force;if(!$i){return 'gone, or not readable: '+$q};` +
	`if([int]$i.Attributes -band 0x441400){return 'a link, or a file kept in the cloud, is not followed: '+$q}};''};$y=P $a;if($y){W 'not read' $y}else{`

const winFileInfo = winPlain + `W 'file' $i.FullName;W 'size' $i.Length;W 'created' (D $i.CreationTime);W 'modified' (D $i.LastWriteTime);W 'attributes' $i.Attributes;W 'owner' (Get-Acl -LiteralPath $a).Owner;` +
	`if(!$i.PSIsContainer){$s=Get-AuthenticodeSignature -LiteralPath $a;W 'signature' $s.Status $s.SignerCertificate.Subject;W 'part of Windows' $s.IsOSBinary;` +
	`W 'says it is' $i.VersionInfo.ProductName $i.VersionInfo.CompanyName $i.VersionInfo.OriginalFilename;` +
	`foreach($x in Get-Content -LiteralPath $a -Stream Zone.Identifier -TotalCount 9){W 'downloaded' $x};` +
	`if($i.Length -lt 200MB){W 'sha256' (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash};`

const winFileInfoBody = winFileInfo + `W 'first bytes' (@(foreach($b in Get-Content -LiteralPath $a -Encoding Byte -TotalCount 16){'{0:x2}' -f $b}) -join ' ')}};`

const winFileSecretBody = winFileInfo + `W 'first bytes' 'not shown, the file may hold secrets'}};`

const winFileHeadBody = winPlain + `if($i.PSIsContainer -or $i.Length -gt 5MB){W 'not read' 'a folder, or too large for a script'}else{W 'size' $i.Length;W 'modified' (D $i.LastWriteTime);` +
	`$c=0;foreach($x in Get-Content -LiteralPath $a -TotalCount 200){$c+=$x.Length;if($c -gt 8000){W '!' 'only the start is shown';break};W 'text' $x}}};`

const winDirListBody = winPlain + `$c=0;foreach($x in Get-ChildItem -LiteralPath $a -Force){$c++;if($c -gt 200){W '!' 'only the first 200 are shown';break};` +
	`$k='file';if($x.PSIsContainer){$k='folder'};W $k $x.Name $x.Length (D $x.LastWriteTime) $x.Attributes}};`

const winPackageOwnerBody = `$c=0;$f=$a.ToLower();foreach($r in 'HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node'){foreach($k in Get-ChildItem -LiteralPath ($r+'\Microsoft\Windows\CurrentVersion\Uninstall')){` +
	`$p=Get-ItemProperty -LiteralPath $k.PSPath;$l=([string]$p.InstallLocation).ToLower().Trim([char]34).TrimEnd('\')+'\';if($l.Length -gt 4 -and $f.StartsWith($l)){$c++;W 'in the folder of' $p.DisplayName $p.Publisher $p.DisplayVersion}}};` +
	`if(!$c){W 'result' 'no installed program names this folder as its own; many do not name one'};` + winPlain + `$s=Get-AuthenticodeSignature -LiteralPath $a;W 'signature' $s.Status $s.SignerCertificate.Subject;W 'part of Windows' $s.IsOSBinary};`

// process_detail: a parent that started after its child is another program
// that got the number of one that ended.
const winProcessDetailBody = `$q=@{};foreach($p in Get-CimInstance Win32_Process){$q[[string]$p.ProcessId]=$p};$p=$q[$a];if(!$p){W 'process' 'gone'}else{` +
	`W 'process' $p.Name $p.ProcessId;W 'program' $p.ExecutablePath;W 'command' $p.CommandLine;W 'started' (D $p.CreationDate);W 'session' $p.SessionId;` +
	`W 'user' (Get-Process -Id $a -IncludeUserName).UserName;$c=0;foreach($m in (Get-Process -Id $a).Modules){if($m.FileName -notlike ($env:SystemRoot+'\*') -and $m.FileName -ne $p.ExecutablePath){$c++;if($c -le 30){W 'library' $m.FileName}}};` +
	`$c=0;foreach($x in $q.Values){if([string]$x.ParentProcessId -eq $a -and $x.CreationDate -ge $p.CreationDate){$c++;if($c -le 20){W 'started by it' $x.ProcessId $x.Name $x.ExecutablePath}}};` +
	`foreach($z in 1..8){$r=$q[[string]$p.ParentProcessId];if(!$r -or $r.ProcessId -eq $p.ProcessId -or $r.CreationDate -gt $p.CreationDate){W 'parent' 'ended';break};W 'parent' $r.ProcessId $r.Name $r.ExecutablePath;$p=$r}};`

const winProcessConnectionsBody = `$t=@{'2'='listening';'5'='connected'};$c=0;foreach($x in Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection){if([string]$x.OwningProcess -eq $a){$c++;if($c -le 50){` +
	`$s=$t[[string]$x.State];if(!$s){$s='state '+$x.State};W 'tcp' $s ($x.LocalAddress+' port '+$x.LocalPort) ($x.RemoteAddress+' port '+$x.RemotePort) (D $x.CreationTime)}}};` +
	`foreach($x in Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetUDPEndpoint){if([string]$x.OwningProcess -eq $a){$c++;if($c -le 50){W 'udp' ($x.LocalAddress+' port '+$x.LocalPort)}}};W 'connections' $c;`

const winUserInfoBody = `$u=$a.Split('\')[-1];$c=0;foreach($x in Get-LocalUser){if($x.Name -eq $u){$c++;W 'account' $x.Name $x.SID;W 'enabled' $x.Enabled;W 'description' $x.Description;W 'last logon' (D $x.LastLogon);W 'password set' (D $x.PasswordLastSet);` +
	`$g=(Get-CimInstance Win32_Group -Filter 'LocalAccount=True AND SID=''S-1-5-32-544''').Name;$m='no';foreach($z in Get-LocalGroupMember -Name $g){if([string]$z.SID -eq [string]$x.SID){$m='yes'}};W 'administrator' $m;` +
	`foreach($p in Get-CimInstance Win32_UserProfile){if($p.SID -eq [string]$x.SID){W 'home' $p.LocalPath;W 'home last used' (D $p.LastUseTime)}}}};if(!$c){W 'account' 'no local account has this name; it may be one of the domain or of Windows'};`

const winUserLoginsBody = `$u=$a.Split('\')[-1];$c=0;$k=@{'2'='at the computer';'3'='network';'8'='network, password sent';'10'='remote desktop'};` +
	`$q='*[System[(EventID=4624 or EventID=4625)] and EventData[Data[@Name=''LogonType'']=''2'' or Data[@Name=''LogonType'']=''3'' or Data[@Name=''LogonType'']=''8'' or Data[@Name=''LogonType'']=''10'']]';` +
	`try{foreach($e in Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 3000 -ErrorAction Stop){$p=$e.Properties;if($p[5].Value -eq $u){$c++;if($c -gt 40){W '!' 'only the last 40 are shown';break};` +
	`if($e.Id -eq 4624){$f='from '+$p[18].Value;if($p[17].Value -like '*\sshd*.exe'){$f='over SSH; the SSH log has the address'};W 'logged on' (D $e.TimeCreated) $k[[string]$p[8].Value] $f}else{W 'refused' (D $e.TimeCreated) $k[[string]$p[10].Value] ('from '+$p[19].Value)}}}}catch{W 'log' $_.Exception.Message};W 'logons found' $c;`

const winSSHLogTailBody = `try{foreach($e in Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 80 -ErrorAction Stop){W 'ssh' (D $e.TimeCreated) $e.Properties[1].Value}}catch{W 'log' $_.Exception.Message};`

const winUnitStatusBody = `$c=0;foreach($s in Get-CimInstance Win32_Service){if($s.Name -eq $a){$c++;W 'service' $s.Name $s.DisplayName;W 'state' $s.State $s.StartMode;W 'runs' $s.PathName;W 'account' $s.StartName;W 'process' $s.ProcessId;W 'description' $s.Description;` +
	`$k='HKLM:\SYSTEM\CurrentControlSet\Services\'+$s.Name;W 'library' (Get-ItemProperty -LiteralPath ($k+'\Parameters')).ServiceDll;W 'after a failure' (Get-ItemProperty -LiteralPath $k).FailureCommand}};if(!$c){W 'service' 'gone'};`

const winUnitLogBody = `$d=$a;foreach($s in Get-CimInstance Win32_Service){if($s.Name -eq $a){$d=$s.DisplayName}};$c=0;` +
	`try{foreach($e in Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager'} -MaxEvents 5000 -ErrorAction Stop){$v=@(foreach($x in $e.Properties){[string]$x.Value});` +
	`if($v -contains $a -or $v -contains $d){$c++;if($c -gt 40){W '!' 'only the last 40 are shown';break};W 'event' (D $e.TimeCreated) $e.Id $e.Message}}}catch{W 'log' $_.Exception.Message};W 'events found' $c;`

const winTaskInfoBody = `$c=0;$n1='root/Microsoft/Windows/TaskScheduler';foreach($t in Get-CimInstance -Namespace $n1 -ClassName MSFT_ScheduledTask){if(($t.TaskPath+$t.TaskName) -eq $a){$c++;W 'task' $a;W 'state' (@{'1'='off';'3'='ready';'4'='running'}[[string]$t.State]);` +
	`W 'author' $t.Author;W 'made' $t.Date;W 'runs as' $t.Principal.UserId $t.Principal.GroupId;W 'hidden' $t.Settings.Hidden;foreach($x in $t.Actions){W 'runs' $x.Execute $x.Arguments $x.WorkingDirectory};foreach($x in $t.Triggers){W 'when' $x.CimClass.CimClassName $x.StartBoundary $x.Repetition.Interval}}};` +
	`if(!$c){W 'task' 'gone'};try{foreach($e in Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';Id=106,140,141,200} -MaxEvents 3000 -ErrorAction Stop){if($e.Properties[0].Value -eq $a){W 'event' (D $e.TimeCreated) $e.Id $e.Properties[1].Value}}}catch{W 'task history' $_.Exception.Message};`

// antivirus_log: settings change far more often than something is found, so
// each has a list of its own. Defender also logs its own housekeeping there,
// dozens of lines after an update, so those are counted and five are shown.
const winAntivirusLogBody = `$l='Microsoft-Windows-Windows Defender/Operational';try{$null=Get-WinEvent -LogName $l -MaxEvents 1 -ErrorAction Stop}catch{W 'log' $_.Exception.Message};` +
	`$c=0;foreach($e in Get-WinEvent -FilterHashtable @{LogName=$l;Id=1006,1015,1116,1117,1121} -MaxEvents 20){$c++;W 'found' (D $e.TimeCreated) $e.Id $e.Message};if(!$c){W 'found' 'nothing in this log'};$i=0;$j=0;` +
	`foreach($e in Get-WinEvent -FilterHashtable @{LogName=$l;Id=5001,5010,5012} -MaxEvents 10){W 'turned off' (D $e.TimeCreated) $e.Id $e.Message};` +
	`foreach($e in Get-WinEvent -FilterHashtable @{LogName=$l;Id=5007} -MaxEvents 500){$m=$e.Message -replace '(?s)^.*?malware\.\s*','';` +
	`if($m -match 'Exclusions|Real-Time Protection|Policy|DisableAnti|TamperProtection|SpyNet|MpEngine|Exploit Guard|ThreatIDDefaultAction|Quarantine'){$i++;if($i -le 15){W 'setting changed' (D $e.TimeCreated) $m}}` +
	`else{$j++;if($j -le 5){W 'other change' (D $e.TimeCreated) $m}}};W 'setting changes' (0+$i) 'and others' (0+$j);`

// powershell_log: Windows itself writes a script to the log as a warning (level
// 3) when it holds something that attacks use. Each is shown once. Driftkey's
// own scans are among them; what looks like one is kept short, but shown, since
// an attacker could make a script look like that.
const winPowerShellLogBody = `$h=@{};$q=@();try{foreach($e in Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104;Level=3} -MaxEvents 1000 -ErrorAction Stop){$s=[string]$e.Properties[2].Value;` +
	`if($h[$s]){$h[$s]++}else{$h[$s]=1;$q+=@{t=$e.TimeCreated;s=$s}}}}catch{W 'log' $_.Exception.Message};` +
	`$c=0;$o=0;foreach($x in $q){$s=$x.s;$k='seen '+$h[$s]+' times';if($s -cmatch '(^|[;{])W ''[a-z]+'' '){$o++;if($o -le 20){if($s.Length -gt 80){$s=$s.Substring(0,80)};W 'like a scan by Driftkey' (D $x.t) $k $s}}` +
	`else{$c++;if($c -le 15){if($s.Length -gt 1200){$s=$s.Substring(0,1200)};W 'script' (D $x.t) $k $s}}};W 'different scripts' ($c+$o);`

var (
	winPathRe = regexp.MustCompile(`^[A-Za-z]:\\[^\x00-\x1f\x7f"<>|?*:/]{1,397}$`)
	winUserRe = regexp.MustCompile(`^([^\x00-\x1f\x7f"/\\\[\]:;|=,+*?<>@]{1,64}\\)?[^\x00-\x1f\x7f"/\\\[\]:;|=,+*?<>@]{1,64}$`)
	winUnitRe = regexp.MustCompile(`^[^\x00-\x1f\x7f"/\\]{1,256}$`)
	winTaskRe = regexp.MustCompile(`^\\[^\x00-\x1f\x7f"/:*?<>|]{1,399}$`)
	winShort  = regexp.MustCompile(`~[0-9]`)
)

func validWinArg(spec FollowUpSpec, arg string) error {
	bad := func(what string) error { return fmt.Errorf("%q is not %s", arg, what) }
	switch spec.Arg {
	case ArgPath, ArgDir:
		if !winPathRe.MatchString(arg) {
			return bad("a full path on a drive")
		}
		for _, p := range strings.Split(arg[3:], `\`) {
			// Windows drops dots and spaces at the end of a name.
			if p == "" || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
				return bad("a plain path")
			}
		}
		if spec.ID == "file_head" && secretWinPath(arg) {
			return ErrSecretPath
		}
	case ArgUser:
		if !winUserRe.MatchString(arg) {
			return bad("an account name")
		}
	case ArgUnit:
		if !winUnitRe.MatchString(arg) {
			return bad("a service name")
		}
	case ArgTask:
		if !winTaskRe.MatchString(arg) {
			return bad("a scheduled task")
		}
	default:
		return ValidArg(spec, arg)
	}
	return nil
}

// secretWinPath is secretPath for Windows. A short name such as CREDEN~1 does
// not say which file it is, so it counts as secret.
func secretWinPath(p string) bool {
	p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	base := p[strings.LastIndexByte(p, '/')+1:]
	if winShort.MatchString(p) || secretName(base, p) {
		return true
	}
	switch base {
	case "sam", "security", "system", "ntds.dit", "ntuser.dat", "usrclass.dat", "unattend.xml", "autounattend.xml", "sysprep.inf", "sysprep.xml", "web.config",
		"login data", "cookies", "key4.db", "logins.json", "pagefile.sys", "hiberfil.sys":
		return true
	}
	for _, d := range []string{"/system32/config/", "/microsoft/credentials/", "/microsoft/protect/", "/microsoft/crypto/", "/microsoft/vault/", "/microsoft/systemcertificates/", "/.azure/"} {
		if strings.Contains(p, d) {
			return true
		}
	}
	return strings.HasPrefix(base, "ssh_host_") && !strings.HasSuffix(base, ".pub")
}

// winFollowUp builds a follow-up check for a Windows host.
func winFollowUp(spec FollowUpSpec, arg string) (Command, error) {
	if spec.win == "" {
		return Command{}, errOnWindows
	}
	if err := validWinArg(spec, arg); err != nil {
		return Command{}, err
	}
	body := spec.win
	if spec.ID == "file_info" && secretWinPath(arg) {
		body = winFileSecretBody
	}
	return Command{id: "followup-" + spec.ID, win: &winCommand{WindowsScript{id: "win-" + spec.ID, body: body, prelude: winFollowPrelude}, arg}}, nil
}

func (w winCommand) line() string {
	if w.arg == "" {
		return w.script.EncodedLine()
	}
	return w.script.EncodedLine(w.arg)
}

// String is the command for a person to read; it is sent encoded.
func (w winCommand) String() string {
	s := "powershell { " + w.script.text() + " }"
	if w.arg != "" {
		s += " '" + strings.ReplaceAll(w.arg, "'", "''") + "'"
	}
	return s
}

// follow runs a follow-up check and writes its rows as lines of text.
func (h *winHost) follow(ctx context.Context, w winCommand) (Result, error) {
	line := w.line()
	if len(line) > MaxWinLine {
		return Result{}, errors.New("this name is too long to send")
	}
	r, err := h.sendLine(ctx, line)
	if err != nil {
		return r, err
	}
	o, err := ParseWindows(r.Stdout)
	r.Stdout = []byte(winText(o))
	return r, err
}

// winText writes rows as "name: value | value". A value cannot start a line of
// its own, except the lines of a file, which nothing reads for meaning.
func winText(o WinOutput) string {
	one := func(s string) string {
		return strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
				return ' '
			}
			return r
		}, s))
	}
	var b strings.Builder
	for _, r := range o.Rows {
		if r[0] == "text" {
			b.WriteString(strings.NewReplacer("\r", " ", "\n", " ").Replace(r[1]) + "\n")
			continue
		}
		var v []string
		for _, f := range r[1:] {
			if f = one(f); f != "" {
				v = append(v, f)
			}
		}
		if len(v) > 0 {
			b.WriteString(r[0] + ": " + strings.Join(v, " | ") + "\n")
		}
	}
	for _, p := range o.Problems {
		b.WriteString("note: " + one(p) + "\n")
	}
	return b.String()
}
