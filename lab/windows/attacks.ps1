# Scans this machine over SSH with the real program, then plants harmless
# copies of what attackers do, one at a time, and checks that a scan reports
# each with a new alert. For GitHub's throwaway runners and nothing else.
#Requires -Version 7
param([string]$Out = 'attack-results')
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This changes the machine it runs on, so it only runs on GitHub-hosted runners.'
}

$work = Join-Path $env:RUNNER_TEMP 'dk-lab'
New-Item -ItemType Directory -Force $work, $Out | Out-Null
$dk = (Resolve-Path ./driftkey.exe).Path
$helper = (Resolve-Path ./helper.exe).Path

# ---- log in to this machine over SSH ----
$key = Join-Path $work 'key'
ssh-keygen -q -t ed25519 -N '' -f $key
if ($LASTEXITCODE -ne 0) { throw 'no key was made' }
$allowed = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
Copy-Item "$key.pub" $allowed -Force
icacls $allowed /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
$config = Join-Path $work 'ssh_config'
Set-Content $config -Encoding ascii -Value @('Host lab-local', '  HostName 127.0.0.1', "  User $env:USERNAME", "  IdentityFile $($key -replace '\\','/')", '  IdentitiesOnly yes')

function Scan([string]$Store, [string]$Name) {
    $started = Get-Date
    $text = & $dk scan lab-local --no-ai --accept-new-host-keys --ssh-config $config --store $Store --format json 2>"$work\err.txt"
    if ($LASTEXITCODE -notin 0, 2) { throw "scan failed ($LASTEXITCODE): $(Get-Content "$work\err.txt" -Raw)" }
    $text | Set-Content (Join-Path $Out "$Name.json") -Encoding utf8
    $r = $text | Out-String | ConvertFrom-Json -Depth 50
    $r | Add-Member seconds ([math]::Round(((Get-Date) - $started).TotalSeconds, 1))
    foreach ($e in $r.errors) { Write-Host "    not complete: $e" }
    $r
}
function Keys($r) { @($r.findings | ForEach-Object { "$($_.check_id) $($_.key)" }) }

if ($env:GITHUB_REF -eq 'refs/heads/windows-trial') { & "$PSScriptRoot/quiet.ps1" -Config $config }

$base = Join-Path $work 'base.db'
$first = Scan $base 'first'
Write-Host "First scan: $($first.seconds) s, $(@($first.findings).Count) alerts"
$first.findings | ForEach-Object { Write-Host "    $($_.check_id) $($_.severity) $($_.title)" }
& $dk baseline accept lab-local --store $base | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'could not accept the first scan' }
$known = @(Keys $first)
$fresh = @()
foreach ($i in 1, 2) {
    $clean = Scan $base "clean$i"
    $new = @($clean.findings | Where-Object { "$($_.check_id) $($_.key)" -notin $known })
    Write-Host "Clean scan ${i}: $($clean.seconds) s, $($new.Count) new alerts"
    $new | ForEach-Object { Write-Host "    $($_.check_id) $($_.severity) $($_.title)" }
    $fresh += $new
    $known += Keys $clean
}
& $dk baseline accept lab-local --store $base | Out-Null

# ---- the collection script ----
$guides = @()
$folder = Join-Path $work 'collected'
New-Item -ItemType Directory -Force $folder | Out-Null
[IO.File]::WriteAllText("$folder\collect.ps1", ((& $dk collect-script --windows 2>$null) -join "`r`n") + "`r`n")
Push-Location $folder
$began = Get-Date
$said = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File collect.ps1 2>&1
$ended = $LASTEXITCODE
Pop-Location
$made = @(Get-ChildItem $folder -Filter 'driftkey-*')
Write-Host "Collection script: $([math]::Round(((Get-Date) - $began).TotalSeconds, 1)) s, exit code $ended"
if ($ended -ne 0 -or $made.Count -ne 1) { $guides += "collection script: $($said -join ' | ')" }
else {
    icacls $made[0].FullName | Out-Host
    $env:XDG_DATA_HOME = Join-Path $work 'data'
    $text = & $dk import $made[0].FullName --name pc1 --no-ai --format json 2>"$work\err.txt"
    if ($LASTEXITCODE -notin 0, 2) { $guides += "import: $(Get-Content "$work\err.txt" -Raw)" }
    else {
        Get-Content "$work\err.txt" | Out-Host
        $text | Set-Content (Join-Path $Out 'imported.json') -Encoding utf8
        $r = $text | Out-String | ConvertFrom-Json -Depth 50
        foreach ($e in $r.errors) { $guides += "imported file, not complete: $e" }
        Write-Host "Imported file: $($made[0].Length) bytes, $(@($r.findings).Count) alerts"
        foreach ($k in $known | Where-Object { $_ -notlike 'X1 *' -and $_ -notin @(Keys $r) }) { $guides += "the imported file does not show $k" }
    }
}

# ---- the attacks ----
$public = 'C:\Users\Public\dk-lab.exe'
$other = 'C:\dk-lab'
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } | Select-Object -First 1).IPAddress
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$sub = 'root/subscription'
$ifeo = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'
$runkey = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$script:started = @()
function Start-Lab([string]$File, [string[]]$With) {
    $a = @{ FilePath = $File; PassThru = $true; WindowStyle = 'Hidden' }
    if ($With) { $a.ArgumentList = $With }
    $script:started += Start-Process @a
}
function Put([string]$To) { New-Item -ItemType Directory -Force (Split-Path $To) | Out-Null; Copy-Item $helper $To -Force; $To }
function Encoded([string]$s) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($s)) }

$attacks = @(
    @{ name = 'program in a public folder'; want = 'W1', 'X1'; plant = { Start-Lab (Put $public) }; clean = { } }
    @{ name = 'false svchost'; want = , 'W2'; plant = { Start-Lab (Put "$other\svchost.exe") }; clean = { } }
    @{ name = 'web server starts a shell'; want = , 'W3'; plant = { Start-Lab (Put "$other\w3wp.exe") 'shell' }; clean = { } }
    @{ name = 'encoded PowerShell'; want = , 'W4'; plant = { Start-Lab $ps '-NoProfile', '-EncodedCommand', (Encoded 'Start-Sleep 500') }; clean = { } }
    @{ name = 'download and run'; want = , 'W4'; plant = { Start-Lab $ps '-NoProfile', '-Command', '"Start-Sleep 500; if (0) { iex (New-Object Net.WebClient).DownloadString(''http://127.0.0.1/x'') }"' }; clean = { } }
    @{ name = 'WMI subscription'; want = , 'W5'; plant = {
            $f = New-CimInstance -Namespace $sub -ClassName __EventFilter -Property @{ Name = 'dk-lab'; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'dk-never.exe'" }
            $c = New-CimInstance -Namespace $sub -ClassName CommandLineEventConsumer -Property @{ Name = 'dk-lab'; CommandLineTemplate = 'cmd.exe /c rem dk-lab' }
            New-CimInstance -Namespace $sub -ClassName __FilterToConsumerBinding -Property @{ Filter = [ref]$f; Consumer = [ref]$c } | Out-Null
        }; clean = { foreach ($c in '__FilterToConsumerBinding', 'CommandLineEventConsumer', '__EventFilter') { Get-CimInstance -Namespace $sub -ClassName $c | Where-Object { "$($_.Name) $($_.Filter)" -match 'dk-lab' } | Remove-CimInstance } } }
    @{ name = 'scheduled task'; want = 'W6', 'S1'; plant = { $null = Put $public; schtasks /create /tn dk-lab /sc onstart /ru SYSTEM /tr $public | Out-Null }; clean = { schtasks /delete /tn dk-lab /f | Out-Null } }
    @{ name = 'service with a shell'; want = 'W7', 'S2'; plant = { sc.exe create dk-lab binPath= 'cmd.exe /c rem dk-lab' start= demand | Out-Null }; clean = { sc.exe delete dk-lab | Out-Null } }
    @{ name = 'service with an unsigned library'; want = 'W7', 'S2'; plant = {
            Copy-Item $helper "$env:SystemRoot\System32\dk-lab.dll"
            sc.exe create dk-lab2 binPath= "$env:SystemRoot\System32\svchost.exe -k dklab" type= share start= demand | Out-Null
            reg add 'HKLM\SYSTEM\CurrentControlSet\Services\dk-lab2\Parameters' /v ServiceDll /t REG_EXPAND_SZ /d '%SystemRoot%\System32\dk-lab.dll' /f | Out-Null
        }; clean = { sc.exe delete dk-lab2 | Out-Null; Remove-Item "$env:SystemRoot\System32\dk-lab.dll" -Force } }
    @{ name = 'run key'; want = 'W8', 'S4'; plant = { reg add $runkey /v dk-lab /d "$public -q" /f | Out-Null }; clean = { reg delete $runkey /v dk-lab /f | Out-Null } }
    @{ name = 'script in the startup folder'; want = 'W8', 'S4'; plant = { Set-Content "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\dk-lab.vbs" "' dk-lab" }
        clean = { Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\dk-lab.vbs" } }
    # Defender takes back a change to sethc.exe where it is on, as on Windows 11.
    @{ name = 'sticky keys'; want = , 'W9'; defended = $true; plant = { reg add $ifeo /v Debugger /d 'C:\Windows\System32\cmd.exe' /f | Out-Null }; clean = { reg delete $ifeo /v Debugger /f 2>&1 | Out-Null } }
    @{ name = 'another program instead'; want = , 'W9'; plant = { reg add ($ifeo -replace 'sethc', 'dk-lab') /v Debugger /d 'C:\dk-lab\other.exe' /f | Out-Null }; clean = { reg delete ($ifeo -replace 'sethc', 'dk-lab') /f 2>&1 | Out-Null } }
    @{ name = 'Defender exclusion'; want = , 'W10'; plant = { Add-MpPreference -ExclusionPath 'C:\Users\Public' }; clean = { Remove-MpPreference -ExclusionPath 'C:\Users\Public' } }
    @{ name = 'erased log'; want = , 'W11'; plant = { wevtutil cl 'Windows PowerShell' }; clean = { } }
    @{ name = 'new administrator'; want = , 'A1'; plant = { net user dk-eve "Dk1!$(New-Guid)".Substring(0, 14) /add | Out-Null; net localgroup Administrators dk-eve /add | Out-Null }; clean = { net user dk-eve /delete | Out-Null } }
    @{ name = 'guessed password'; want = , 'W12'; plant = {
            $pw = "Dk1!$(New-Guid)".Substring(0, 14)
            net accounts /lockoutthreshold:0 | Out-Null
            net user dk-bob $pw /add | Out-Null
            foreach ($i in 1..12) { net use "\\$ip\IPC$" "/user:$env:COMPUTERNAME\dk-bob" "wrong$i" 2>&1 | Out-Null }
            net use "\\$ip\IPC$" "/user:$env:COMPUTERNAME\dk-bob" $pw 2>&1 | Out-Host
        }; clean = { net use "\\$ip\IPC$" /delete /y 2>&1 | Out-Null; net user dk-bob /delete | Out-Null } }
    @{ name = 'SSH key'; want = , 'S3'; plant = { ssh-keygen -q -t ed25519 -N '' -C dk-lab -f "$work\second"; Add-Content $allowed (Get-Content "$work\second.pub") }; clean = { Copy-Item "$key.pub" $allowed -Force; Remove-Item "$work\second*" } }
    @{ name = 'open port'; want = , 'N1'; plant = { Start-Lab (Put "$other\dk-listen.exe") 'listen', "${ip}:4455" }; clean = { } }
    @{ name = 'remote shell'; want = , 'W14'; plant = {
            Start-Lab (Put "$other\dk-listen.exe") 'listen', "${ip}:4455"; Start-Sleep 2
            Start-Lab $ps '-NoProfile', '-Command', "`"`$c = New-Object Net.Sockets.TcpClient('$ip', 4455); Start-Sleep 500`""
        }; clean = { } }
)

# Runs the commands of a guide as a person would, but answers the questions
# they ask. The full scan by Defender takes hours, so it is left out.
# $Later is set when another guide for the same thing ran before, which may have
# removed it already.
function Invoke-Guide($Steps, [bool]$Later) {
    $bad = @()
    foreach ($s in $Steps) {
        if (-not $s.command -or $s.command -match 'Start-MpScan') { continue }
        $file = Join-Path $work 'step.ps1'
        # With a byte order mark, or PowerShell 5.1 misreads other letters.
        Set-Content $file -Encoding utf8BOM -Value ('$ErrorActionPreference = ''Continue''; $ConfirmPreference = ''None''; ' + ($s.command -replace '-Confirm\b', '-Confirm:$false'))
        $out = & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file 2>&1
        $wrong = @($out | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
        # PowerShell gives one error in several lines, broken anywhere.
        $said = ($wrong | ForEach-Object { "$_".Trim() }) -join ' '
        # Windows 11 has no web folder; the step tells the person to adjust the path.
        if ($said -match 'Cannot find path .C:\\inetpub') { continue }
        if ($Later -and $said -match 'does not exist|No value exists|ObjectNotFound') { continue }
        if ($wrong.Count) { $bad += "$($s.text)`n          $($s.command)`n          $(($wrong | Select-Object -First 4 | ForEach-Object { "$_".Trim() }) -join ' ')" }
    }
    $bad
}

$failed = @()
foreach ($a in $attacks) {
    $store = Join-Path $work 'attack.db'
    Remove-Item "$store*" -ErrorAction SilentlyContinue
    Copy-Item $base $store
    $script:started = @()
    $new = @(); $why = ''; $r = $null; $fixes = @{}
    try {
        & $a.plant
        Start-Sleep 3
        $r = Scan $store ('attack ' + $a.name)
        $new = @($r.findings | Where-Object { "$($_.check_id) $($_.key)" -notin $known })
        $fixes = & (Resolve-Path ./checks.exe).Path guides (Join-Path $Out "attack $($a.name).json") | Out-String | ConvertFrom-Json -Depth 20 -AsHashtable
    } catch { $why = "$_" }
    $ids = @($new.check_id | Sort-Object -Unique)
    $missing = @($a.want | Where-Object { $_ -notin $ids })
    if ($missing.Count -eq 0 -and -not $why) { Write-Host "PASS  $($a.name) (found: $ids)" }
    elseif ($a.defended -and -not $why -and (Get-MpComputerStatus).RealTimeProtectionEnabled) { Write-Host "SKIP  $($a.name): Defender is on and undid it" }
    else { $failed += $a.name; Write-Host "FAIL  $($a.name) (found: $ids, missing: $missing) $why" }
    # What an attack leaves in the logs belongs to that attack alone.
    # An update of Defender that ends during a scan is not part of it either: its
    # program is gone before its signature can be read, so it raises a low alert.
    $about = @($new | Where-Object { $_.check_id -in $a.want -and -not ($_.check_id -eq 'X1' -and $_.severity -eq 'low' -and
        $_.title -match '(C:\\Windows\\SystemTemp\\[0-9A-F-]{36}MpCommU\\mpam-fe_bd\.exe)$' -and -not (Test-Path -LiteralPath $Matches[1])) })
    foreach ($f in $about) {
        Write-Host "      $($f.severity) $($f.title)"
        $g = $fixes[$f.key]
        if (-not $g) { $guides += "$($a.name): no guide for $($f.check_id)"; continue }
        foreach ($b in Invoke-Guide $g.investigate $false) { $guides += "$($a.name), $($f.check_id): $b" }
    }
    $later = $false
    foreach ($f in $about) {
        $g = $fixes[$f.key]
        if (-not $g) { continue }
        foreach ($b in Invoke-Guide $g.contain $later) { $guides += "$($a.name), $($f.check_id): $b" }
        $later = $true
    }
    if ($about.Count) {
        try {
            $after = @(Keys (Scan $store ('after ' + $a.name)))
            # A guide cannot undo what is in a log, and some leave the last step to a person.
            foreach ($f in $about | Where-Object { $_.check_id -notin 'W11', 'W12', 'S1', 'S2', 'S3', 'N1', 'X1', 'A1', 'W7' }) {
                if ("$($f.check_id) $($f.key)" -in $after) { $guides += "$($a.name): $($f.check_id) is still there after its guide" }
            }
        } catch { $guides += "$($a.name): the scan after the guide failed: $_" }
    }
    foreach ($p in $script:started) { taskkill /f /t /pid $p.Id 2>&1 | Out-Null }
    Get-Process dk-lab, dk-listen, w3wp, svchost -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$other\*" -or $_.Path -eq $public } | Stop-Process -Force
    try { & $a.clean 2>&1 | Out-Null } catch { Write-Host "    cleaning up: $_" }
}
# ---- the follow-up checks ----
# Each line is a check, its argument, and what its answer must hold.
$script:started = @()
New-Item -ItemType Directory -Force $other | Out-Null
Start-Lab (Put $public) @('listen', "${ip}:4456")
$id = $script:started[0].Id
Set-Content "$other\note.ps1" -Encoding ascii -Value "Write-Host 'dk note'"
Set-Content "$other\note.ps1" -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://example.com/x"
New-Item -ItemType Junction -Path 'C:\dk-link' -Target 'C:\Windows' | Out-Null
schtasks /create /tn dk-lab /sc onstart /ru SYSTEM /tr $public | Out-Null
Start-Sleep 2
# Now and then Windows does not log the change; then the check cannot show it.
$logged = Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007 } -ErrorAction SilentlyContinue | Where-Object Message -match 'Exclusions.Paths'
$excluded = if ($logged) { 'setting changed: .*Exclusions.Paths' } else { 'setting changes: ' }
$asked = @(
    @("file_info=$public", 'signature: NotSigned'), @("file_info=C:\Windows\System32\cmd.exe", 'part of Windows: True'), @("file_info=$other\note.ps1", 'downloaded: HostUrl'),
    @("file_info=C:\Windows\System32\config\SAM", 'not shown'), @("file_info=C:\dk-link\System32\cmd.exe", 'is not followed'), @("file_info=C:\dk-none\x", 'gone'),
    @("file_head=$other\note.ps1", 'dk note'), @("dir_list=$other", 'file: note.ps1'), @("package_owner=$env:ProgramFiles\Git\cmd\git.exe", 'Git'),
    @("process_detail=$id", 'parent: \d+'), @("process_connections=$id", 'listening'), @("user_info=$env:USERNAME", 'administrator: yes'), @("user_logins=$env:USERNAME", 'logons found'),
    @('ssh_log', 'Accepted'), @('unit_status=sshd', 'runs: '), @('unit_log=sshd', 'events found: '), @('task_info=\dk-lab', 'runs: '), @('antivirus_log', $excluded), @('powershell_log', 'different scripts: ')
)
$answers = (& (Resolve-Path ./checks.exe).Path $base $config @($asked | ForEach-Object { $_[0] }) | Out-String)
Set-Content (Join-Path $Out 'followups.txt') $answers -Encoding utf8
Write-Host $answers
foreach ($q in $asked) {
    $part = [regex]::Match($answers, '(?ms)^CHECK ' + [regex]::Escape($q[0]) + ' \(.*?(?=^CHECK |\z)').Value
    if (($part -split "`n", 2)[1] -notmatch $q[1]) { $guides += "follow-up check $($q[0]): no '$($q[1])' in its answer" }
}
foreach ($m in [regex]::Matches($answers, '(?m)^CHECK FAILED.*$')) { $guides += $m.Value }
schtasks /delete /tn dk-lab /f | Out-Null
cmd /c rmdir C:\dk-link
foreach ($p in $script:started) { taskkill /f /t /pid $p.Id 2>&1 | Out-Null }

Remove-Item $public, $other -Recurse -Force -ErrorAction SilentlyContinue

if ($fresh.Count) { Write-Host "Clean scans raised $($fresh.Count) new alerts." }
foreach ($g in $guides) { Write-Host "GUIDE $g" }
if ($failed.Count) { throw "$($failed.Count) of $($attacks.Count) attacks were missed: $($failed -join ', ')" }
if ($guides.Count) { throw "$($guides.Count) problems with the response guides, follow-up checks or collection script" }
Write-Host "All $($attacks.Count) attacks were found, and the guides and follow-up checks worked."
