package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// WatchedFile is a shell startup file, the loader's preload list or a sudo
// rules file, with a fingerprint of its content.
type WatchedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Owner  string `json:"owner"`
	Mode   string `json:"mode"`
	// Lines are the file's first non-blank, non-comment lines.
	Lines []string `json:"lines"`
}

// Module is a loaded kernel module.
type Module struct {
	Name string `json:"name"`
	// Taint holds the kernel's taint letters for the module, such as "OE"
	// for an out-of-tree, unsigned module. Empty for ordinary ones.
	Taint string `json:"taint,omitempty"`
}

// SUIDFile is a file that runs with its owner's or group's rights.
type SUIDFile struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`
	Mode  string `json:"mode"`
}

const (
	maxFileLines = 60
	maxFileLine  = 512
)

// WatchedFiles reads the files that run code at login or for every program.
func WatchedFiles(ctx context.Context, t transport.Transport) ([]WatchedFile, error) {
	out, err := runOK(ctx, t, transport.WatchedFiles())
	if out == nil {
		return nil, err
	}
	return ParseWatchedFiles(out), err
}

// ParseWatchedFiles parses the watched-files script output. A section whose
// first line is not the script's "#DK" line is skipped. Values that look like
// secrets are masked in the lines of shell startup files; the hash still
// covers the whole file. Sudo rules and the preload list hold none, and
// masking would garble them ("NOPASSWD: ALL").
func ParseWatchedFiles(out []byte) []WatchedFile {
	var files []WatchedFile
	for _, sec := range parseSections(out) {
		if len(sec.Lines) == 0 || len(files) >= maxRecords {
			continue
		}
		f := strings.Fields(sec.Lines[0])
		if len(f) < 3 || f[0] != "#DK" || !isHex(f[1], 64) {
			continue
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			continue
		}
		wf := WatchedFile{Path: clean(sec.Name), SHA256: f[1], Size: size, Lines: []string{}}
		if len(f) >= 4 {
			wf.Owner, wf.Mode = splitOwnerMode(f[3])
		}
		startup := sec.Name != "/etc/ld.so.preload" && sec.Name != "/etc/sudoers" && !strings.HasPrefix(sec.Name, "/etc/sudoers.d/")
		for _, l := range sec.Lines[1:] {
			if len(wf.Lines) >= maxFileLines {
				break
			}
			if l = strings.TrimSpace(clean(l)); l != "" {
				if r := []rune(l); len(r) > maxFileLine {
					l = string(r[:maxFileLine])
				}
				if startup {
					l = maskShellLine(l)
				}
				wf.Lines = append(wf.Lines, l)
			}
		}
		files = append(files, wf)
	}
	return files
}

// Modules reads /proc/modules.
func Modules(ctx context.Context, t transport.Transport) ([]Module, error) {
	out, err := runOK(ctx, t, transport.KernelModules())
	if out == nil {
		return nil, err
	}
	return ParseModules(out), err
}

// ParseModules parses /proc/modules: "name size refs deps state addr
// [(taint)]". Lines that do not look like that are skipped.
func ParseModules(out []byte) []Module {
	var mods []Module
	eachLine(out, func(line string) bool {
		f := strings.Fields(line)
		if len(f) < 6 || !moduleName(f[0]) {
			return true
		}
		if _, err := strconv.Atoi(f[1]); err != nil {
			return true
		}
		m := Module{Name: f[0]}
		if len(f) >= 7 {
			t := strings.Trim(f[6], "()")
			if t != "" && strings.Trim(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" && len(t) <= 16 {
				m.Taint = t
			}
		}
		mods = append(mods, m)
		return len(mods) < maxRecords
	})
	return mods
}

// SUID lists set-user-id and set-group-id files.
func SUID(ctx context.Context, t transport.Transport) ([]SUIDFile, error) {
	out, err := runOK(ctx, t, transport.SUIDFiles())
	if out == nil {
		return nil, err
	}
	files, perr := parseSUID(out)
	return files, errors.Join(err, perr)
}

// ParseSUID parses "<path>\t<owner>:<mode>" lines. complete is false when
// files are missing from the list.
func ParseSUID(out []byte) (files []SUIDFile, complete bool) {
	files, err := parseSUID(out)
	return files, err == nil
}

var (
	errSUIDMore = errors.New("more than 2000 set-user-id files, the rest are not listed")
	errSUIDSlow = errors.New("searching the mounted file systems under /etc, /run, /boot, /mnt and /media took too long, some set-user-id files may be missing")
)

func parseSUID(out []byte) (files []SUIDFile, err error) {
	complete := false
	var errs []error
	eachLine(out, func(line string) bool {
		if line == "#END" {
			complete = true
			return false
		}
		switch line {
		case "#MORE":
			errs = append(errs, errSUIDMore)
			return true
		case "#SLOW":
			errs = append(errs, errSUIDSlow)
			return true
		}
		p, om, ok := strings.Cut(line, "\t")
		if !ok || !strings.HasPrefix(p, "/") {
			return true
		}
		f := SUIDFile{Path: clean(p)}
		f.Owner, f.Mode = splitOwnerMode(om)
		files = append(files, f)
		return len(files) < maxRecords
	})
	if !complete {
		errs = append(errs, errTruncated)
	}
	return files, errors.Join(errs...)
}

// splitOwnerMode splits "root:4755"; a malformed value gives empty fields.
func splitOwnerMode(s string) (owner, mode string) {
	o, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok || m == "" || len(m) > 4 || strings.Trim(m, "01234567") != "" {
		return "", ""
	}
	return clean(o), m
}

func isHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == ""
}

func moduleName(s string) bool {
	return s != "" && len(s) <= 64 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
}
