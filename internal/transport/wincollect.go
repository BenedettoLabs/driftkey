package transport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// The collection script for Windows hosts Driftkey cannot reach. It writes the
// same kind of file as the one for Linux, with the scripts of a Windows scan.

func winCollectSteps() []WindowsScript {
	return append([]WindowsScript{WindowsProbe()}, WindowsCollectors()...)
}

func winCollectSum() string {
	h := sha256.New()
	for _, s := range winCollectSteps() {
		h.Write([]byte(s.id + "\x00" + s.text() + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// WindowsCollectScript returns the collection script for Windows. version is
// only a comment.
func WindowsCollectScript(version string) string {
	var steps strings.Builder
	for _, s := range winCollectSteps() {
		steps.WriteString("\r\nStep '" + s.id + "' {\r\n" + s.body + "\r\n}\r\n")
	}
	text := strings.NewReplacer(
		"@VERSION@", plainVersion(version),
		"@FORMAT@", strconv.Itoa(collectFormat),
		"@SUM@", winCollectSum(),
		"@MAX@", strconv.Itoa(MaxOutput),
		"@PRELUDE@", winPrelude,
	).Replace(strings.ReplaceAll(winCollectTemplate, "\n", "\r\n"))
	return strings.Replace(text, "@STEPS@", steps.String(), 1)
}

const winCollectTemplate = `# Driftkey collection script for Windows, made by Driftkey @VERSION@.
#
# WHAT IT DOES: collects what a Driftkey scan reads, on a Windows computer that
# Driftkey cannot reach. It runs the same fixed commands as a scan and writes
# what they print to one file. You then import that file into Driftkey elsewhere.
#
# WHAT IT CHANGES: it only adds one output file, in the folder you run it in.
# It installs nothing and sends nothing. Windows may note in its own logs that
# the script ran.
#
# HOW TO RUN IT: read it, copy it to the computer, open Windows PowerShell with
# "Run as administrator", go to its folder and type:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File collect.ps1
#
# First compare its SHA-256 with the one Driftkey showed (Get-FileHash
# collect.ps1), and run it in a folder only administrators can write to. Without
# administrator rights it still works, but misses a lot.
#
# KEEP THE FILE PRIVATE: it lists accounts, running programs with their command
# lines, SSH public keys, scheduled tasks and logons.
#
# The commands start below the line "The steps". Each one is copied exactly
# from the Driftkey program.

function Stop-Here($why) { Write-Host ('driftkey: ' + $why); exit 1 }
if ($PSVersionTable.PSVersion.Major -lt 5) { Stop-Here 'this script needs Windows PowerShell 5.1' }
if ($env:PROCESSOR_ARCHITEW6432) { Stop-Here 'this is the 32-bit PowerShell; use the other one' }
if ($PWD.Provider.Name -ne 'FileSystem') { Stop-Here 'go to a folder on a disk first' }
@PRELUDE@

function Now { [int64][math]::Floor(((T (Get-Date)) - 116444736000000000) / 10000000) }
$parts = @()
$steps = 0
# Each step may take 5 minutes.
function Step($name, $body) {
    Write-Host ('  ' + $name)
    $script:n = 0
    $script:dl = (Get-Date).AddMinutes(5)
    $rows = @(& $body)
    $text = ($rows + ('DKEND ' + $script:n)) -join [string][char]10
    if ($text.Length -gt @MAX@) { $text = $text.Substring(0, @MAX@) }
    $script:parts += ('step ' + $name + ' 0 ' + $text.Length + ' 0'), $text, ''
    $script:steps++
}

# The file is made first, empty, for this account and administrators only.
$who = & ($env:SystemRoot + '\System32\whoami.exe') /user /fo csv /nh
$me = ''
if ($who -match 'S-1-[0-9-]+') { $me = $Matches[0] }
$host1 = ([string]$env:COMPUTERNAME) -replace '[^A-Za-z0-9._-]', ''
$file = Join-Path $PWD.ProviderPath ('driftkey-' + $host1 + '-' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd') + '-' + ('{0:x8}' -f (Get-Random -Maximum 2147483647)))
if (!(New-Item -ItemType File -Path $file)) { Stop-Here 'cannot write in this folder; run the script from one you may write to' }
$null = & ($env:SystemRoot + '\System32\icacls.exe') $file /inheritance:r /grant:r ('*' + $me + ':F') '*S-1-5-18:F' '*S-1-5-32-544:F'
if (!$me -or $LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $file; Stop-Here 'cannot keep the file private in this folder; use one on a disk of this computer' }

if (!((& ($env:SystemRoot + '\System32\whoami.exe') /groups /fo csv /nh) -match 'S-1-16-(12288|16384)')) { Write-Host 'Not running as administrator: much will be missing.' }
Write-Host 'Collecting. This can take a few minutes.'
$parts += 'driftkey-collect @FORMAT@', 'scripts @SUM@', ('time ' + (Now)), ('pid ' + $PID)

# ---------------------------------------------------------------- The steps
@STEPS@
# ------------------------------------------------------- Writing the file
$parts += ('end ' + $steps + ' ' + (Now)), ''
$failed = $null
Set-Content -LiteralPath $file -Value ($parts -join [string][char]10) -Encoding Ascii -NoNewline -ErrorVariable failed
if ($failed) { Remove-Item -LiteralPath $file; Stop-Here 'cannot write the file; is the disk full?' }

Write-Host ''
Write-Host 'Done. The results are in this one file, which only you and administrators can read:'
$file
Write-Host ('SHA-256: ' + (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower())
Write-Host ''
Write-Host 'Treat it as confidential. Copy it to the computer with Driftkey, compare the'
Write-Host 'SHA-256 there, and run: driftkey import <file>'
Write-Host 'or use Hosts, Add hosts in the dashboard. Then delete it here.'
`

// winReplay answers a Windows scan from a collected file.
type winReplay struct{ replay }

func (r *winReplay) Windows(ctx context.Context) (map[string]WinStep, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := map[string]WinStep{}
	for _, s := range WindowsCollectors() {
		res, ok := r.c.steps[s.id]
		if !ok {
			out[s.id] = WinStep{Err: errors.New("not in the collected file")}
			continue
		}
		o, err := ParseWindows(res.Stdout)
		out[s.id] = WinStep{o, err}
	}
	return out, nil
}

func (r *winReplay) Run(context.Context, Command) (Result, error) { return Result{}, errOnWindows }
