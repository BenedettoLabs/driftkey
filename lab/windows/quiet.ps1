# Counts the Security log entries that ways of listing services and drivers
# leave behind. For GitHub's throwaway runners.
$ErrorActionPreference = 'SilentlyContinue'
$ways = [ordered]@{
    'nothing'                    = { }
    'Win32_Service'              = { Get-CimInstance Win32_Service }
    'Win32_Service, three values' = { Get-CimInstance -Query 'SELECT Name,State,PathName FROM Win32_Service' }
    'Win32_SystemDriver'         = { Get-CimInstance Win32_SystemDriver }
    'Get-Service'                = { Get-Service | ForEach-Object { $_.Name + $_.Status + $_.DisplayName } }
    'Get-Service with start type' = { Get-Service | ForEach-Object { $_.StartType } }
    'registry'                   = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' | ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath } }
    'sc query'                   = { sc.exe query type= all state= all bufsize= 300000 }
    'loaded modules'             = { driverquery.exe /fo csv }
    'Win32_Process'              = { Get-CimInstance Win32_Process }
    'process owners'             = { Get-Process -IncludeUserName }
}
foreach ($k in $ways.Keys) {
    Start-Sleep 3
    $from = Get-Date
    $n = @(& $ways[$k]).Count
    $took = ((Get-Date) - $from).TotalSeconds
    Start-Sleep 3
    $e = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; StartTime = $from } | Group-Object Id | ForEach-Object { "$($_.Name): $($_.Count)" })
    '{0,-28} {1,6} rows {2,6:n1} s   events {3}' -f $k, $n, $took, ($e -join ', ')
}
