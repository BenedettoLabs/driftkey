# Counts the Security log entries that each part of a scan leaves behind over
# SSH: such a login has every privilege switched on, and Windows logs the use
# of some. For GitHub's throwaway runners.
param([string]$Config)
$ErrorActionPreference = 'Continue'
auditpol /get /category:'Privilege Use', 'Object Access', 'Detailed Tracking' | Where-Object { $_ -match 'Success|Failure' } | ForEach-Object { "QUIET policy $($_.Trim())" }
$l = Get-WinEvent -ListLog Security
"QUIET the Security log holds $([int]($l.MaximumSizeInBytes / 1MB)) MB and has $($l.RecordCount) entries"
$ways = [ordered]@{ 'nothing' = 'cmd /c exit'; 'PowerShell alone' = 'powershell -NoProfile -Command 1' }
foreach ($s in & ./checks.exe steps) { $id, $line = $s -split "`t", 2; $ways[$id] = $line }
foreach ($w in $ways.Keys) {
    $from = Get-Date
    $i = [Diagnostics.ProcessStartInfo]::new('ssh')
    foreach ($a in '-F', $Config, '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=NUL', 'lab-local', $ways[$w]) { $i.ArgumentList.Add($a) }
    $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($i)
    $null = $p.StandardError.ReadToEndAsync()
    $n = @($p.StandardOutput.ReadToEnd() -split "`n").Count
    $p.WaitForExit()
    $took = ((Get-Date) - $from).TotalSeconds
    Start-Sleep 2
    $e = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; StartTime = $from } -ErrorAction SilentlyContinue)
    $kinds = $e | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name): $($_.Count)" }
    $by = $e | Where-Object Id -eq 4674 | Group-Object { "$($_.Properties[4].Value) $($_.Properties[5].Value) $($_.Properties[9].Value) $(Split-Path -Leaf $_.Properties[11].Value)" -replace '\s+', ' ' } | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Count)x $($_.Name)" }
    'QUIET {0,-16} {1,5} lines {2,5:n1} s {3,5} entries  {4}  {5}' -f $w, $n, $took, $e.Count, ($kinds -join ', '), ($by -join ' / ')
}
