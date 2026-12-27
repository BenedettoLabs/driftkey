# Scans this machine over WinRM, encrypted over HTTP and over HTTPS, as an
# administrator and as a plain user. For GitHub's throwaway runners only.
#Requires -Version 7
param([string]$Out = 'attack-results')
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This changes the machine it runs on, so it only runs on GitHub-hosted runners.'
}
$work = Join-Path $env:RUNNER_TEMP 'dk-winrm'
New-Item -ItemType Directory -Force $work, $Out | Out-Null
$dk = (Resolve-Path ./driftkey.exe).Path

# Nobody else reaches it; connections from the machine to itself pass.
New-NetFirewallRule -DisplayName 'dk-lab no WinRM from outside' -Direction Inbound -Action Block -Protocol TCP -LocalPort 5985, 5986 | Out-Null
powershell.exe -NoProfile -Command {
    Enable-PSRemoting -SkipNetworkProfileCheck -Force | Out-Null
    $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
    Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
    New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force | Out-Null
    'service: AllowUnencrypted ' + (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value + ', Basic ' + (Get-Item WSMan:\localhost\Service\Auth\Basic).Value + ', certificate ' + $c.Thumbprint
} | Out-Host

function Account([string]$Name, [string]$Group) {
    $p = 'Dk1!' + [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(20))
    Write-Host "::add-mask::$p"
    New-LocalUser $Name -Password (ConvertTo-SecureString $p -AsPlainText -Force) | Out-Null
    Add-LocalGroupMember -SID $Group -Member $Name
    [IO.File]::WriteAllText("$HOME\dk-$Name", "$p`n")
}
Account 'dkadmin' 'S-1-5-32-544'
Account 'dkuser' 'S-1-5-32-580'
[IO.File]::WriteAllText("$HOME\dk-wrong", "not-the-password`n")

$db = Join-Path $work 'winrm.db'
@('name,address,user,password_file,connect'
    'http-admin,127.0.0.1,dkadmin,~/dk-dkadmin,winrm-http'
    'https-admin,127.0.0.1,.\dkadmin,~/dk-dkadmin,winrm'
    'https-user,127.0.0.1,dkuser,~/dk-dkuser,winrm'
    'http-wrong,127.0.0.1,dkadmin,~/dk-wrong,winrm-http') | Set-Content "$work\hosts.csv" -Encoding ascii
& $dk hosts import "$work\hosts.csv" --store $db | Out-Host

$bad = @()
foreach ($h in 'http-admin', 'https-admin', 'https-user', 'http-wrong') {
    $from = Get-Date
    $text = & $dk scan $h --no-ai --accept-new-host-keys --store $db --format json 2>"$work\err.txt"
    $code = $LASTEXITCODE
    $took = [math]::Round(((Get-Date) - $from).TotalSeconds, 1)
    if ($h -eq 'http-wrong') {
        $said = "$(Get-Content "$work\err.txt" -Raw)".Trim()
        Write-Host "WINRM ${h}: exit $code, $said"
        if ($said -notmatch 'refused the user name or password') { $bad += "${h}: $said" }
        continue
    }
    if ($code -notin 0, 2) { $bad += "${h}: exit $code, $(Get-Content "$work\err.txt" -Raw)"; continue }
    $text | Set-Content (Join-Path $Out "$h.json") -Encoding utf8
    $r = $text | Out-String | ConvertFrom-Json -Depth 50
    Start-Sleep 2
    $e = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; StartTime = $from } -ErrorAction SilentlyContinue)
    Write-Host "WINRM ${h}: $took s, $(@($r.findings).Count) alerts, $($e.Count) Security log entries ($(@($e | Where-Object Id -eq 4674).Count) of 4674)"
    foreach ($x in $r.errors) { Write-Host "WINRM     not complete: $x"; if ($h -notlike '*user') { $bad += "${h}: $x" } }
    $r.findings | ForEach-Object { Write-Host "WINRM     $($_.check_id) $($_.severity) $($_.title)" }
    if (Select-String -Path "$work\err.txt" -Pattern '.' -Quiet) { Get-Content "$work\err.txt" | ForEach-Object { Write-Host "WINRM     said: $_" } }
}
foreach ($n in 'dkadmin', 'dkuser') { Remove-LocalUser $n }
Remove-Item "$HOME\dk-dkadmin", "$HOME\dk-dkuser", "$HOME\dk-wrong"
if ($bad) { $bad | ForEach-Object { Write-Host "WINRM FAIL $_" }; exit 1 }
Write-Host 'WINRM all as expected'
