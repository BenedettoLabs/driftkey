package agent

// windowsNotes tells a model how to read what comes from a Windows host. The
// records use the same kinds for both systems.
const windowsNotes = `Entries of a Windows host have "os" set to "windows", or a check ID that starts with W. There a cron item is a scheduled task, a unit is a service, a module is a driver, and a file is an entry or script that starts at logon. ` +
	`For such a host suggest only read-only PowerShell (such as Get-Process, Get-Service, Get-ScheduledTask, Get-WinEvent or Get-AuthenticodeSignature), never Linux commands. ` +
	`svchost.exe, lsass.exe and services.exe in C:\Windows\System32, the ports 135, 139, 445 and 5985, and tasks under \Microsoft\Windows\ are ordinary parts of Windows; the same names in another folder are not.`
