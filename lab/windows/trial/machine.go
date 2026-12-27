package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	regOpenSSH  = `HKLM\SOFTWARE\OpenSSH`
	regEnv      = `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	regBlockLog = `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	powershell  = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
)

// onRunner refuses to go on anywhere but on a throwaway GitHub machine: this
// program lets a key in, changes the registry and fills logs.
func onRunner(goos string, env func(string) string) error {
	if goos != "windows" || env("GITHUB_ACTIONS") != "true" || env("RUNNER_ENVIRONMENT") != "github-hosted" {
		return errors.New("this changes the machine it runs on, so it only runs on GitHub's own Windows runners")
	}
	return nil
}

// tool runs one of Windows' own programs on this machine. Never PowerShell,
// which would write to the logs being measured.
func tool(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", name+".exe"), args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", name, err, head(string(out), 200))
	}
	return string(out), nil
}

func sshDir() string { return filepath.Join(os.Getenv("ProgramData"), "ssh") }

// allowKey lets the key log in as an administrator, from this machine only.
func (b *bench) allowKey(key ssh.PublicKey, options string) error {
	file := filepath.Join(sshDir(), "administrators_authorized_keys")
	if err := os.WriteFile(file, []byte(options+string(ssh.MarshalAuthorizedKey(key))), 0o600); err != nil {
		return err
	}
	// sshd ignores the file when anyone but SYSTEM and Administrators can
	// reach it.
	_, err := b.tool("icacls", file, "/inheritance:r", "/grant", "*S-1-5-18:F", "/grant", "*S-1-5-32-544:F")
	return err
}

// setShell sets sshd's default shell. Each connection reads it anew.
func (b *bench) setShell(shell string) error {
	b.hangUp()
	if shell == "powershell" {
		_, err := b.tool("reg", "add", regOpenSSH, "/v", "DefaultShell", "/t", "REG_SZ", "/d", powershell, "/f")
		return err
	}
	// Without the value sshd uses cmd. Removing one that is not there fails.
	_, _ = b.tool("reg", "delete", regOpenSSH, "/v", "DefaultShell", "/f")
	return nil
}

// setLockdown turns Constrained Language Mode on or off for every PowerShell
// started from now on. It is PowerShell's own debug switch, read from the
// machine's environment in the registry.
func (b *bench) setLockdown(on bool) error {
	b.hangUp()
	if on {
		_, err := b.tool("reg", "add", regEnv, "/v", "__PSLockdownPolicy", "/t", "REG_SZ", "/d", "4", "/f")
		return err
	}
	_, err := b.tool("reg", "delete", regEnv, "/v", "__PSLockdownPolicy", "/f")
	return err
}

func (b *bench) setBlockLogging(on bool) error {
	if on {
		_, err := b.tool("reg", "add", regBlockLog, "/v", "EnableScriptBlockLogging", "/t", "REG_DWORD", "/d", "1", "/f")
		return err
	}
	_, err := b.tool("reg", "delete", regBlockLog, "/v", "EnableScriptBlockLogging", "/f")
	return err
}

// running says whether a process with this id and name exists.
func (b *bench) running(pid int, name string) (bool, error) {
	out, err := b.tool("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH")
	return strings.Contains(strings.ToLower(out), `"`+strings.ToLower(name)+`","`+strconv.Itoa(pid)+`"`), err
}

var csvPID = regexp.MustCompile(`(?m)^"[^"]+","(\d+)"`)

func (b *bench) powershells() map[int]bool {
	out, _ := b.tool("tasklist", "/FI", "IMAGENAME eq powershell.exe", "/FO", "CSV", "/NH")
	pids := map[int]bool{}
	for _, m := range csvPID.FindAllStringSubmatch(out, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil {
			pids[n] = true
		}
	}
	return pids
}

// Logs whose growth is measured.
var logs = []string{"Windows PowerShell", "Microsoft-Windows-PowerShell/Operational", "OpenSSH/Operational", "Security"}

// raiseLogs makes the logs big enough that nothing is overwritten while they
// are measured, and returns their limits from before.
func (b *bench) raiseLogs() (map[string]string, error) {
	was := map[string]string{}
	var errs []error
	for _, l := range logs {
		out, err := b.tool("wevtutil", "gl", l)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		was[l] = field(out, "maxSize") + " bytes, enabled " + field(out, "enabled")
		if _, err := b.tool("wevtutil", "sl", l, "/ms:209715200"); err != nil {
			errs = append(errs, err)
		}
	}
	return was, errors.Join(errs...)
}

// field finds "name: value" in the output of wevtutil.
func field(out, name string) string {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// mark is the number the next event of a log will get.
func (b *bench) mark(log string) (uint64, error) {
	// Counting on from the oldest record is wrong for a log that was cleared.
	out, err := b.tool("wevtutil", "qe", log, "/c:1", "/rd:true", "/f:xml")
	if err != nil {
		return 0, err
	}
	m := recordID.FindStringSubmatch(out)
	if m == nil {
		return 0, nil // empty
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	return n + 1, err
}

func (b *bench) marks() map[string]uint64 {
	time.Sleep(b.settle) // events are written a moment after they happen
	m := map[string]uint64{}
	for _, l := range logs {
		if n, err := b.mark(l); err == nil {
			m[l] = n
		}
	}
	return m
}

func since(mark uint64) string { return fmt.Sprintf("/q:*[System[(EventRecordID>=%d)]]", mark) }

type growth struct {
	Events int `json:"events"`
	// FileBytes is the size of a log file that holds only the new events. Log
	// files grow in steps of 64 KB.
	FileBytes int64 `json:"file_bytes"`
	// DataChars is the text in the new events. A log stores it as UTF-16, so
	// two bytes each.
	DataChars int            `json:"data_chars"`
	ByID      map[string]int `json:"by_id"`
	Error     string         `json:"error,omitempty"`
}

var (
	recordID  = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
	eventID   = regexp.MustCompile(`<EventID[^>]*>(\d+)</EventID>`)
	eventData = regexp.MustCompile(`(?s)<Data(?: Name=['"]([^'"]*)['"])?>(.*?)</Data>`)
)

// grown measures what was added to each log since the marks.
func (b *bench) grown(from map[string]uint64) map[string]growth {
	time.Sleep(b.settle)
	res := map[string]growth{}
	for l, n := range from {
		g := growth{ByID: map[string]int{}}
		out, err := b.tool("wevtutil", "qe", l, since(n), "/f:xml")
		if err != nil {
			g.Error = err.Error()
		}
		for _, m := range eventID.FindAllStringSubmatch(out, -1) {
			g.Events++
			g.ByID[m[1]]++
		}
		for _, m := range eventData.FindAllStringSubmatch(out, -1) {
			g.DataChars += len(m[2])
		}
		file := filepath.Join(b.tmp, "grown.evtx")
		if _, err := b.tool("wevtutil", "epl", l, file, since(n), "/ow:true"); err != nil {
			g.Error = err.Error()
		} else if st, err := os.Stat(file); err == nil {
			g.FileBytes = st.Size()
		}
		res[l] = g
	}
	return res
}
