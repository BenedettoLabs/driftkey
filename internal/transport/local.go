package transport

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrNotLinux is returned for a scan of this computer when it is not Linux.
var ErrNotLinux = errors.New("Driftkey can scan the computer it runs on only when that is Linux; from here, scan Linux hosts over SSH")

// localPath is where commands on this computer are looked for. The PATH
// Driftkey was started with may name folders anyone can write to.
const localPath = "/usr/sbin:/usr/bin:/sbin:/bin"

// killWait is how long a stopped command may hold on to its output.
const killWait = 2 * time.Second

// localTransport runs commands on the computer Driftkey runs on.
type localTransport struct {
	session
	// listing is the process that made the process list, or sudo running it.
	listing int
}

// LocalTarget describes this computer.
func LocalTarget() Target {
	t := Target{Alias: LocalName, HostName: "localhost"}
	if u, err := user.Current(); err == nil {
		t.User = u.Username
	}
	return t
}

// OpenLocal prepares to scan the computer Driftkey runs on.
func OpenLocal(ctx context.Context, sudo string) (Transport, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrNotLinux
	}
	if os.Geteuid() == 0 {
		sudo = "never" // root already
	}
	l := &localTransport{}
	l.send = l.sendLocal
	if err := l.probe(ctx, sudo); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *localTransport) Close() error { return nil }

func (l *localTransport) sendLocal(ctx context.Context, id string, argv []string, stdin string) (Result, error) {
	prog := findProgram(argv[0])
	if prog == "" { // as a shell says it
		return Result{ExitCode: 127, Stderr: []byte(argv[0] + ": not found")}, nil
	}
	stdout := &limitedBuffer{max: MaxOutput}
	stderr := &limitedBuffer{max: maxStderr}
	cmd := exec.CommandContext(ctx, prog, argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Env = []string{"PATH=" + localPath, "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), stdout, stderr
	// A group of its own, to stop everything a script started. What runs
	// under sudo belongs to root and cannot be signaled: it ends when it
	// writes to the output closed after killWait, as when SSH disconnects.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = killWait
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	if id == Processes().id {
		l.listing = cmd.Process.Pid
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	case err = <-done:
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	res := Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.truncated}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if res.ExitCode = exitErr.ExitCode(); res.ExitCode < 0 {
			res.ExitCode = 128
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				res.ExitCode += int(ws.Signal())
			}
		}
		err = nil
	}
	return res, err
}

func findProgram(name string) string {
	if strings.Contains(name, "/") {
		return name
	}
	for _, dir := range filepath.SplitList(localPath) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// Own names the processes that were Driftkey itself during a scan.
type Own struct {
	// Alone are left out by themselves: Driftkey.
	Alone []int
	// Copies are other running copies of the same program file, such as its
	// dashboard. They are left out like Alone if the process list has them with
	// the program Exe and one of Users.
	Copies []int
	Exe    string
	// Users are the accounts that could change the scan anyway: root, the one
	// Driftkey runs as and the owner of the program file.
	Users []int
	// Tree are left out with everything they started.
	Tree []int
}

// Own finds the running copies of this program. It compares the files, not
// their names, so another program cannot pass as Driftkey by its name.
func (l *localTransport) Own() Own {
	own := Own{Alone: []int{os.Getpid()}}
	if l.listing != 0 {
		own.Tree = []int{l.listing}
	}
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return own
	}
	own.Exe, _ = os.Readlink("/proc/self/exe")
	own.Users = []int{0, os.Geteuid()}
	if st, ok := self.Sys().(*syscall.Stat_t); ok {
		own.Users = append(own.Users, int(st.Uid))
	}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		if fi, err := os.Stat(d + "/exe"); err == nil && os.SameFile(self, fi) {
			if pid, err := strconv.Atoi(filepath.Base(d)); err == nil && pid != os.Getpid() {
				own.Copies = append(own.Copies, pid)
			}
		}
	}
	return own
}
