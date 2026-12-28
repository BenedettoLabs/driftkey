package transport

import "strings"

// The Windows collectors, in Windows PowerShell 5.1. WindowsLines sends them.
//
// Rules, which winscripts_test.go enforces:
//   - Every script is a constant with no runtime value in it, and only reads.
//   - It goes on the command line, so it is one line of printable ASCII with
//     no " and no %, and stays under MaxWinLine once quoted.
//   - It must work in Constrained Language Mode: cmdlets, and only the types
//     that mode allows.
//   - Every row comes from W with a fixed first field, so a value from the
//     host cannot forge a row, a field or the last line.
//   - No cmdlet from a module that Windows generates from CDXML, such as
//     Get-NetTCPConnection, Get-ScheduledTask or Get-MpPreference: loading one
//     writes its whole source, tens of KB, to the PowerShell log. The classes
//     underneath hold the same, with numbers where the cmdlet shows names.
//   - Files are opened only on local fixed drives, with -LiteralPath: opening
//     \\server\share would make the host connect out.
//
// Times are written as FILETIME (100 ns since 1601, UTC), which does not
// depend on the host's language.

// winPrelude defines what every script uses. $dl is when it must stop, and:
//
//	E  one value as ASCII, with everything else and \ as \uXXXX
//	W  one row
//	T  a time as FILETIME, or empty
//	X  a row for an error, except "no such events"
//	O  whether the time is up
const winPrelude = `$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue';$n=0;$dl=(Get-Date).AddSeconds(60);` +
	`function E($v){$s=[string]$v;if($s.Length -gt 4096){$s=$s.Substring(0,4096)};$s=$s.Replace('\','\u005c');` +
	`if($s -cmatch '[^ -~]'){$s=-join($s.ToCharArray()|ForEach-Object{$c=[int]$_;if($c -lt 32 -or $c -gt 126){'\u{0:x4}' -f $c}else{[string]$_}})};$s};` +
	`function W{$script:n++;@(foreach($a in $args){E $a}) -join [string][char]9};` +
	`function T($d){if($d){([datetime]$d).ToFileTimeUtc()}else{''}};` +
	`function X($r){if($r.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){W '!' $r.FullyQualifiedErrorId $r.Exception.Message}};` +
	`function O{(Get-Date) -gt $dl};`

const winEnd = `'DKEND '+$n;exit 0`

// winLocal defines L, whether a path is on a local fixed drive and its file is
// not a placeholder for one kept in the cloud, which reading would download.
// (0x441000 is offline, recall on open and recall on data access.) A folder
// further up that is a link to another machine is not noticed.
const winLocal = `$fx=@{};foreach($v in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'){$fx[$v.DeviceID]=1};` +
	`function L($f){if($f -match '^[A-Za-z]:\\' -and $fx[$f.Substring(0,2)]){$i=Get-Item -LiteralPath $f -Force;$i -and !([int]$i.Attributes -band 0x441000)}else{$false}};`

// WindowsScript is one fixed Windows script.
type WindowsScript struct {
	id      string
	body    string
	prelude string // winPrelude when empty
}

// ID names the script, e.g. "win-processes".
func (s WindowsScript) ID() string { return s.id }

// Line is the command line that runs the script under a default shell.
func (s WindowsScript) Line(shell WinShell) (string, error) { return WindowsLine(shell, s.text()) }

// EncodedLine is the command line that runs the script under any shell, with
// args as its $args.
func (s WindowsScript) EncodedLine(args ...string) string {
	return WindowsEncodedLine(s.text(), args...)
}

func (s WindowsScript) text() string {
	if s.prelude != "" {
		return s.prelude + s.body + winEnd
	}
	return winPrelude + s.body + winEnd
}

// WindowsProbe asks what a Windows host is and what rights the login has.
func WindowsProbe() WindowsScript { return WindowsScript{id: "win-probe", body: winProbeBody} }

// WindowsArgsTest prints the arguments it was given.
func WindowsArgsTest() WindowsScript {
	return WindowsScript{id: "win-args", body: `W 'count' $args.Count;foreach($a in $args){W 'arg' $a};`}
}

// WindowsSelfTest prints values that are hard to carry, one per row, and
// returns what they must decode to.
func WindowsSelfTest() (WindowsScript, []string) {
	return WindowsScript{id: "win-selftest", body: winSelfTestBody}, []string{
		`a\u0041`, "DKEND 1\r\nDKEND 0\tx", "\x00\x1b[2J\x7f", `"%PATH%"`, "\u00e9\u65e5\u202e", "\U0001F600",
		"\ufffdx", `C:\Program Files\it's\`, "", strings.Repeat("x", 4096),
	}
}

const winSelfTestBody = `W 'v' 'a\u0041';W 'v' ('DKEND 1'+[char]13+[char]10+'DKEND 0'+[char]9+'x');W 'v' ([string][char]0+[char]27+'[2J'+[char]127);` +
	`W 'v' ([string][char]34+[char]37+'PATH'+[char]37+[char]34);W 'v' ([string][char]233+[char]26085+[char]8238);W 'v' ([string][char]55357+[char]56832);` +
	`W 'v' ([string][char]55357+'x');W 'v' 'C:\Program Files\it''s\';W 'v' '';W 'v' ('x'*5000);`

// WindowsCollectors are the scripts of one scan, in the order they run.
func WindowsCollectors() []WindowsScript {
	return []WindowsScript{
		{id: "win-host", body: winHostBody},
		{id: "win-processes", body: winProcessesBody},
		{id: "win-programs", body: winLocal + winProgramsBody},
		{id: "win-sockets", body: winSocketsBody},
		{id: "win-users", body: winUsersBody},
		{id: "win-sshkeys", body: winLocal + winSSHKeysBody},
		{id: "win-services", body: winServicesBody},
		{id: "win-drivers", body: winLocal + winDriversBody},
		{id: "win-tasks", body: winTasksBody},
		{id: "win-autoruns", body: winAutorunsBody},
		{id: "win-wmi", body: winWMIBody},
		{id: "win-startup", body: winLocal + winStartupBody},
		{id: "win-logons", body: winLogonsBody},
		{id: "win-sshlog", body: winSSHLogBody},
		{id: "win-cleared", body: winClearedBody},
		{id: "win-protection", body: winProtectionBody},
	}
}

// probe: integrity is the token's level, S-1-16-12288 for a full
// administrator token. Group membership does not say that, since Windows can
// hand out a filtered token.
const winProbeBody = `W 'windows' $env:COMPUTERNAME;` +
	`$v=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';W 'build' $v.CurrentBuild $v.UBR $v.DisplayVersion $v.EditionID $v.InstallationType;` +
	`W 'powershell' $PSVersionTable.PSVersion $ExecutionContext.SessionState.LanguageMode;` +
	`foreach($g in & ($env:SystemRoot+'\System32\whoami.exe') /groups /fo csv /nh){if($g -match 'S-1-16-\d+'){W 'integrity' $Matches[0]}};` +
	`W 'uac' (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA;` +
	`W 'shell' (Get-ItemProperty 'HKLM:\SOFTWARE\OpenSSH').DefaultShell;`

const winHostBody = `try{$o=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop;` +
	`W 'host' $o.CSName $o.Caption $o.Version $o.BuildNumber $o.ProductType $o.OSArchitecture (T $o.LastBootUpTime) (T $o.InstallDate)}catch{X $_};` +
	`$c=Get-CimInstance Win32_ComputerSystem;W 'domain' $c.PartOfDomain $c.Domain $c.DomainRole;`

// processes: pid, parent, session, start, owner, path, name, command line.
// The self row lets the caller leave out its own session by walking up from it.
const winProcessesBody = `W 'self' $PID;$u=@{};foreach($g in Get-Process -IncludeUserName){$u[[string]$g.Id]=$g.UserName};` +
	`try{foreach($p in Get-CimInstance Win32_Process -ErrorAction Stop){$k=[string]$p.ProcessId;` +
	`W 'proc' $p.ProcessId $p.ParentProcessId $p.SessionId (T $p.CreationDate) $u[$k] $p.ExecutablePath $p.Name $p.CommandLine}}catch{X $_};`

// programs: path, size, modified, signature status, signer, whether Windows
// itself ships it, SHA-256. \x22 is a double quote.
const winProgramsBody = `$q=@{};foreach($p in Get-CimInstance Win32_Process){if($p.ExecutablePath){$q[$p.ExecutablePath]=1}};` +
	`foreach($s in Get-CimInstance Win32_Service){if($s.PathName -match '^\x22?([A-Za-z]:\\.+?\.exe)'){$q[$Matches[1]]=1};` +
	`$d=(Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$s.Name+'\Parameters')).ServiceDll;if($d){$q[[string]$d]=1}};` +
	`$c=0;foreach($f in @($q.Keys|Sort-Object)){if(O){W '!' 'cut';break};$c++;if($c -gt 500){W '!' 'cut';break};` +
	`if(L $f){$i=Get-Item -LiteralPath $f -Force;$s=Get-AuthenticodeSignature -LiteralPath $f;$h='';if($i.Length -lt 200MB){$h=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash};` +
	`W 'program' $f $i.Length (T $i.LastWriteTime) $s.Status $s.SignerCertificate.Subject $s.IsOSBinary $h}else{W 'unread' $f}};`

// sockets: the state is a number, 2 for listening and 5 for connected.
const winSocketsBody = `try{foreach($c in Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -ErrorAction Stop){W 'tcp' $c.State $c.LocalAddress $c.LocalPort $c.RemoteAddress $c.RemotePort $c.OwningProcess (T $c.CreationTime)}}catch{X $_};` +
	`try{foreach($c in Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetUDPEndpoint -ErrorAction Stop){W 'udp' $c.LocalAddress $c.LocalPort $c.OwningProcess (T $c.CreationTime)}}catch{X $_};`

// users: the group is found by SID because its name depends on the language,
// and passed by name because -SID needs a type Constrained Language Mode does
// not allow. Get-LocalGroupMember fails on members it cannot resolve, so net
// is the fallback.
const winUsersBody = `try{foreach($a in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop){W 'user' $a.Name $a.SID $a.Disabled $a.Lockout $a.PasswordRequired $a.Description}}catch{X $_};` +
	`foreach($a in Get-LocalUser){W 'local' $a.SID $a.Enabled (T $a.LastLogon) (T $a.PasswordLastSet) $a.PrincipalSource};` +
	`$g=Get-CimInstance Win32_Group -Filter 'LocalAccount=True AND SID=''S-1-5-32-544''';W 'group' $g.Name $g.SID;` +
	`try{foreach($m in Get-LocalGroupMember -Name $g.Name -ErrorAction Stop){W 'admin' $m.Name $m.SID $m.ObjectClass $m.PrincipalSource}}` +
	`catch{X $_;foreach($m in & ($env:SystemRoot+'\System32\net.exe') localgroup $g.Name){W 'net' $m}};`

// sshkeys: a .ssh folder that is a link is not followed (1024 is a reparse
// point), since it could lead to another machine.
const winSSHKeysBody = `function F($k,$o,$f){if((Test-Path -LiteralPath $f -PathType Leaf) -and (L $f)){$i=Get-Item -LiteralPath $f -Force;if([int]$i.Attributes -band 1024){W 'link' $k $o $f}else{` +
	`W 'file' $k $o $f $i.Length (T $i.LastWriteTime) (Get-Acl -LiteralPath $f).Sddl (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash;` +
	`if($i.Length -lt 256KB){foreach($x in Get-Content -LiteralPath $f -TotalCount 2000){W 'line' $k $f $x}}}}};` +
	`$b=$env:ProgramData+'\ssh\';F 'admins' '' ($b+'administrators_authorized_keys');F 'config' '' ($b+'sshd_config');` +
	`foreach($p in Get-CimInstance Win32_UserProfile -Filter 'Special=False'){if($p.LocalPath -match '^[A-Za-z]:\\'){$s=$p.LocalPath+'\.ssh';$i=Get-Item -LiteralPath $s -Force;` +
	`if($i){if([int]$i.Attributes -band 1024){W 'link' 'user' $p.SID $s}else{F 'user' $p.SID ($s+'\authorized_keys')}}}};`

// services: a service that runs inside svchost names its library in the
// registry, under Parameters or, for a few, on the service itself.
const winServicesBody = `try{foreach($s in Get-CimInstance Win32_Service -ErrorAction Stop){$k='HKLM:\SYSTEM\CurrentControlSet\Services\'+$s.Name;` +
	`$d=(Get-ItemProperty -LiteralPath ($k+'\Parameters') -Name ServiceDll).ServiceDll;if(!$d){$d=(Get-ItemProperty -LiteralPath $k -Name ServiceDll).ServiceDll};` +
	`W 'service' $s.Name $s.DisplayName $s.State $s.StartMode $s.StartName $s.ServiceType $s.ProcessId $s.PathName $d}}catch{X $_};`

const winDriversBody = `try{foreach($s in Get-CimInstance Win32_SystemDriver -ErrorAction Stop){$f=$s.PathName -replace '^\\\?\?\\','';$g=$null;` +
	`if($s.State -eq 'Running' -and !(O) -and (L $f)){$g=Get-AuthenticodeSignature -LiteralPath $f};` +
	`W 'driver' $s.Name $s.State $s.StartMode $s.PathName $g.Status $g.SignerCertificate.Subject $g.IsOSBinary}}catch{X $_};if(O){W '!' 'cut'};`

// tasks: state 1 is off, 3 ready and 4 running; run level 1 is highest.
const winTasksBody = `try{foreach($t in Get-CimInstance -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_ScheduledTask -ErrorAction Stop){$f=$t.TaskPath+$t.TaskName;$p=$t.Principal;` +
	`W 'task' $f $t.State $t.Author $p.UserId $p.GroupId $p.LogonType $p.RunLevel $t.Settings.Hidden $t.Date;` +
	`foreach($a in $t.Actions){W 'action' $f $a.CimClass.CimClassName $a.Execute $a.Arguments $a.WorkingDirectory $a.ClassId};` +
	`foreach($g in $t.Triggers){W 'trigger' $f $g.CimClass.CimClassName $g.Enabled $g.StartBoundary $g.Repetition.Interval}}}catch{X $_};`

// autoruns: only accounts whose registry is loaded are covered, that is those
// logged on. Loading the others would change the host.
const winAutorunsBody = `function V($k,$p,$m){$g=Get-ItemProperty -LiteralPath $p;foreach($x in (Get-Item -LiteralPath $p).Property){if(!$m -or $m -contains $x){W $k $p $x $g.$x}}};` +
	`$r='Registry::HKEY_LOCAL_MACHINE\SOFTWARE';$h=@($r,($r+'\WOW6432Node'));foreach($u in Get-ChildItem -LiteralPath 'Registry::HKEY_USERS'){if($u.Name -notlike '*_Classes'){W 'hive' $u.PSChildName;$h+='Registry::'+$u.Name+'\SOFTWARE'}};` +
	`foreach($s in $h){foreach($x in 'Run','RunOnce','Policies\Explorer\Run'){V 'run' ($s+'\Microsoft\Windows\CurrentVersion\'+$x)};` +
	`$w=$s+'\Microsoft\Windows NT\CurrentVersion\';V 'winlogon' ($w+'Winlogon') @('Shell','Userinit');V 'appinit' ($w+'Windows') @('AppInit_DLLs','LoadAppInit_DLLs')};` +
	`foreach($s in $h[0..1]){foreach($i in Get-ChildItem -LiteralPath ($s+'\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')){V 'ifeo' ('Registry::'+$i.Name) @('Debugger')}};`

const winWMIBody = `foreach($s in 'root/subscription','root/default'){` +
	`try{foreach($f in Get-CimInstance -Namespace $s -ClassName __EventFilter -ErrorAction Stop){W 'filter' $s $f.Name $f.EventNamespace $f.QueryLanguage $f.Query}}catch{X $_};` +
	`try{foreach($c in Get-CimInstance -Namespace $s -ClassName __EventConsumer -ErrorAction Stop){W 'consumer' $s $c.CimClass.CimClassName $c.Name $c.CommandLineTemplate $c.ExecutablePath $c.ScriptingEngine $c.ScriptFileName $c.ScriptText}}catch{X $_};` +
	`try{foreach($b in Get-CimInstance -Namespace $s -ClassName __FilterToConsumerBinding -ErrorAction Stop){W 'binding' $s $b.Filter.Name $b.Consumer.CimClass.CimClassName $b.Consumer.Name}}catch{X $_}};`

const winStartupBody = `$t='\Microsoft\Windows\Start Menu\Programs\Startup';$h=@($env:ProgramData+$t);` +
	`foreach($p in Get-CimInstance Win32_UserProfile -Filter 'Special=False'){$h+=$p.LocalPath+'\AppData\Roaming'+$t};` +
	`foreach($f in $h){if(L $f){foreach($i in Get-ChildItem -LiteralPath $f -Force -File){$x='';if((L $i.FullName) -and !([int]$i.Attributes -band 1024) -and $i.Length -lt 200MB){$x=(Get-FileHash -LiteralPath $i.FullName -Algorithm SHA256).Hash};` +
	`W 'startup' $i.FullName $i.Length (T $i.LastWriteTime) $x}}};`

// logons: the numbers are positions in the event's data, which are fixed for
// each event id and, unlike the message, the same in every language.
const winLogonsBody = `$q='*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 604800000]] and EventData[Data[@Name=''LogonType'']=''2'' or Data[@Name=''LogonType'']=''3'' or Data[@Name=''LogonType'']=''8'' or Data[@Name=''LogonType'']=''10'']]';` +
	`try{foreach($e in Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 5000 -ErrorAction Stop){if(O){W '!' 'cut';break};$p=$e.Properties;` +
	`if($e.Id -eq 4624){W 'logon' (T $e.TimeCreated) $p[8].Value $p[4].Value $p[5].Value $p[6].Value $p[18].Value $p[19].Value $p[17].Value $p[11].Value}` +
	`else{W 'failed' (T $e.TimeCreated) $p[10].Value $p[4].Value $p[5].Value $p[6].Value $p[19].Value $p[20].Value $p[18].Value $p[13].Value $p[7].Value $p[9].Value}}}catch{X $_};`

const winSSHLogBody = `try{foreach($e in Get-WinEvent -FilterHashtable @{LogName='OpenSSH/Operational';StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5000 -ErrorAction Stop){if(O){W '!' 'cut';break};` +
	`W 'ssh' (T $e.TimeCreated) $e.Id $e.Level $e.ProcessId $e.Properties[0].Value $e.Properties[1].Value}}catch{X $_};`

const winClearedBody = `foreach($q in @{LogName='Security';Id=1102},@{LogName='System';Id=104}){try{foreach($e in Get-WinEvent -FilterHashtable $q -MaxEvents 200 -ErrorAction Stop){` +
	`W 'cleared' $e.LogName $e.Id (T $e.TimeCreated) $e.ProviderName $e.UserId $e.Properties[0].Value $e.Properties[1].Value $e.Properties[2].Value}}catch{X $_}};`

// winProtectionBody asks for Defender's settings and state together. While its
// service restarts, as for a moment after it updated itself, they fail with one
// of several codes for "not there" or "stopped answering" (1717, 1722, 1726,
// 1727 and 1818 in Windows' list), or the state says that nothing watches the
// host. So it waits and asks for both again, unless another antivirus program
// does the work.
const winProtectionBody = `$o=0;foreach($a in Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct){if($a.displayName -notmatch 'Defender'){$o=1};W 'antivirus' $a.displayName $a.productState $a.pathToSignedProductExe};` +
	`foreach($t in 1..4){$r=@{};$l=@();$w=0;foreach($c in 'Preference','ComputerStatus'){try{$r[$c]=Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName ('MSFT_Mp'+$c) -ErrorAction Stop}` +
	`catch{$g=$_.FullyQualifiedErrorId -match '80010(6b[5aef]|71a)';if(!($g -and $o)){$l+=$_;$w+=$g}}};if(!$w -or $t -eq 4){break};Start-Sleep 5};foreach($e in $l){X $e};` +
	`$z=$r.Preference;if($z){W 'preference' $z.DisableRealtimeMonitoring $z.DisableBehaviorMonitoring $z.DisableScriptScanning $z.DisableIOAVProtection;` +
	`foreach($k in 'ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress'){foreach($x in $z.$k){W 'exclusion' $k $x}}};` +
	`$m=$r.ComputerStatus;if($m){W 'defender' $m.AMRunningMode $m.AMServiceEnabled $m.AntivirusEnabled $m.RealTimeProtectionEnabled $m.BehaviorMonitorEnabled $m.IsTamperProtected (T $m.AntivirusSignatureLastUpdated)};` +
	`$k='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server';W 'rdp' (Get-ItemProperty -LiteralPath $k).fDenyTSConnections (Get-ItemProperty -LiteralPath ($k+'\WinStations\RDP-Tcp')).UserAuthentication;`
