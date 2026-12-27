# Counts the Security log entries that ways of reading a host leave behind when
# they run over SSH, as a scan does: a login over SSH has every privilege
# switched on, and Windows logs the use of some. For GitHub's throwaway runners.
param([string]$Config)
$ErrorActionPreference = 'Continue'
$k = "'HKLM:\SYSTEM\CurrentControlSet\Services'"
$ways = [ordered]@{
    'nothing'                    = '1'
    'Win32_Service'              = 'Get-CimInstance Win32_Service'
    'Win32_Service, few values'  = "Get-CimInstance -Query 'SELECT Name,State,ProcessId FROM Win32_Service'"
    'Win32_Service, all by name' = "Get-CimInstance -Query 'SELECT Name,DisplayName,State,StartMode,StartName,ServiceType,ProcessId,PathName FROM Win32_Service'"
    'Get-Service'                = 'Get-Service | ForEach-Object { $_.Name + $_.Status }'
    'Get-Service, start type'    = 'Get-Service | ForEach-Object { $_.StartType }'
    'registry'                   = "Get-ChildItem $k | ForEach-Object { Get-ItemProperty -LiteralPath `$_.PSPath }"
    'registry, parameters'       = "Get-ChildItem $k | ForEach-Object { Get-ItemProperty -LiteralPath (`$_.PSPath + '\Parameters') -Name ServiceDll }"
    'sc queryex'                 = 'sc.exe queryex type= service state= all'
    'Win32_SystemDriver'         = 'Get-CimInstance Win32_SystemDriver'
    'Win32_Process'              = 'Get-CimInstance Win32_Process'
    'process owners'             = 'Get-Process -IncludeUserName'
    'tasks'                      = 'Get-CimInstance -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_ScheduledTask'
    'accounts'                   = "Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True'"
}
foreach ($w in $ways.Keys) {
    $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("`$ErrorActionPreference='SilentlyContinue';`$ProgressPreference='SilentlyContinue';@($($ways[$w])).Count"))
    $from = Get-Date
    $n = ssh -F $Config -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL lab-local powershell -NoProfile -NonInteractive -EncodedCommand $code 2>$null
    $took = ((Get-Date) - $from).TotalSeconds
    Start-Sleep 2
    $e = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; StartTime = $from } -ErrorAction SilentlyContinue)
    $by = $e | Where-Object Id -eq 4674 | Group-Object { "$($_.Properties[4].Value) $($_.Properties[5].Value) $($_.Properties[9].Value) $($_.Properties[11].Value)" -replace '\s+', ' ' } | Sort-Object Count -Descending | Select-Object -First 2 | ForEach-Object { "$($_.Count)x $($_.Name)" }
    'QUIET {0,-28} {1,6} rows {2,6:n1} s  {3,6} events  {4}' -f $w, "$n".Trim(), $took, $e.Count, ($by -join ' / ')
}
