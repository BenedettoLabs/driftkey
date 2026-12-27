# Scans this machine again with Microsoft Defender fully on. Runs after
# winrm.ps1, which makes the accounts. For GitHub's throwaway runners only.
#Requires -Version 7
param([switch]$WatchHelper)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This changes the machine it runs on, so it only runs on GitHub-hosted runners.'
}
$work = Join-Path $env:RUNNER_TEMP 'dk-winrm'
$dk = (Resolve-Path ./driftkey.exe).Path
$db = Join-Path $work 'winrm.db'
$bad = @()

# GitHub's machines run a helper of their own, provjobd.exe, from a temporary
# folder. Defender takes it for harmful once a scan reads it, and stops it. So
# that one file is left out, unless -WatchHelper.
$helper = @(Get-Process -Name 'provjobd*' -ErrorAction SilentlyContinue | Where-Object Path | Select-Object -ExpandProperty Path -Unique)
Write-Host "DEFENDER GitHub's helper: $($helper -join ' '), left out: $(-not $WatchHelper)"
if (-not $WatchHelper) { foreach ($x in $helper) { Add-MpPreference -ExclusionPath $x } }

# ---- all of it once more with Microsoft Defender fully on ----
# These machines come with it off, or told to skip whole drives.
$d = Get-MpPreference
foreach ($x in $d.ExclusionPath | Where-Object { $WatchHelper -or $_ -notin $helper }) { Remove-MpPreference -ExclusionPath $x -ErrorAction Continue }
foreach ($x in $d.ExclusionProcess) { Remove-MpPreference -ExclusionProcess $x -ErrorAction Continue }
foreach ($x in $d.ExclusionExtension) { Remove-MpPreference -ExclusionExtension $x -ErrorAction Continue }
Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false -DisableIOAVProtection $false -ErrorAction Continue
foreach ($i in 1..12) { $m = Get-MpComputerStatus; if ($m.RealTimeProtectionEnabled) { break }; Start-Sleep 5 }
$d = Get-MpPreference
Write-Host "DEFENDER real-time $($m.RealTimeProtectionEnabled), behavior $($m.BehaviorMonitorEnabled), script scanning off: $($d.DisableScriptScanning), exceptions: $($d.ExclusionPath -join ' '), definitions of $($m.AntivirusSignatureLastUpdated)"
# Microsoft's harmless test text for script scanning, in two parts so that this
# file is not stopped itself.
$test = "'AMSI Test Sample: " + "7e72c3ce-861b-4339-8740-0ac1484c1386'"
$said = powershell.exe -NoProfile -Command $test 2>&1 | Out-String
$watching = $said -match 'ScriptContainedMaliciousContent|malicious content'
Write-Host "DEFENDER stops the test script: $watching"
if (-not $m.RealTimeProtectionEnabled -or -not $watching) { $bad += 'Defender could not be turned on, so scans with it were not tested' }
$began = Get-Date
foreach ($h in 'http-admin', 'https-admin', 'setup-ssh') {
    foreach ($i in 1, 2) {
        $from = Get-Date
        $r = & $dk scan $h --no-ai --store $db --format json 2>"$work\err.txt" | Out-String | ConvertFrom-Json -Depth 50
        Write-Host "DEFENDER ${h}: $([math]::Round(((Get-Date) - $from).TotalSeconds, 1)) s, $($r.counts.processes) processes, $(@($r.findings).Count) alerts"
        $r.findings | ForEach-Object { Write-Host "DEFENDER     $($_.check_id) $($_.severity) $($_.title)" }
        if (-not $r -or @($r.errors).Count) { $bad += "${h} with Defender on: $(@($r.errors) -join '; ') $(Get-Content "$work\err.txt" -Raw)" }
    }
}
$folder = Join-Path $work 'collected'
New-Item -ItemType Directory -Force $folder | Out-Null
[IO.File]::WriteAllText("$folder\collect.ps1", ((& $dk collect-script --windows 2>$null) -join "`r`n") + "`r`n")
Push-Location $folder
$said = powershell.exe -NoProfile -ExecutionPolicy Bypass -File collect.ps1 2>&1
$ended = $LASTEXITCODE
Pop-Location
$made = @(Get-ChildItem $folder -Filter 'driftkey-*')
Write-Host "DEFENDER collection script: exit $ended, $($made.Count) file, $($made[0].Length) bytes"
if ($ended -ne 0 -or $made.Count -ne 1) { $bad += "collection script with Defender on: $($said -join ' | ')" }
Start-Sleep 5
$all = @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1015, 1116, 1117, 1121; StartTime = $began } -ErrorAction SilentlyContinue | Where-Object Message -notmatch 'AMSI_Test|MpTest')
$ours = 'Temp\\provjobd\.exe\d+\s'
$found = @($all | Where-Object Message -notmatch $ours)
Write-Host "DEFENDER objected to GitHub's helper $($all.Count - $found.Count) times"
Write-Host "DEFENDER objected $($found.Count) times"
Write-Host "DEFENDER GitHub's helper still runs: $(@(Get-Process -Name 'provjobd*' -ErrorAction SilentlyContinue).Count) of $($helper.Count)"
foreach ($e in $found) { $bad += "Defender objected: $($e.Message -replace '\s+', ' ')" }

foreach ($n in 'dkadmin', 'dkuser', 'dksetssh', 'dksetrm') { Remove-LocalUser $n }
Remove-Item "$HOME\dk-*", "$env:ProgramData\ssh\administrators_authorized_keys"
Remove-NetFirewallRule -Name driftkey-winrm
if ($bad) { $bad | ForEach-Object { Write-Host "DEFENDER FAIL $_" }; exit 1 }
Write-Host 'DEFENDER all as expected'
# Or the exit code of the last program, a refused sign-in, fails the job.
exit 0
