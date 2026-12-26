package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// ModuleView is how the kernel's lists of loaded modules differ.
type ModuleView struct {
	Hidden []HiddenModule `json:"hidden,omitempty"`
	// Taint is the kernel's taint number, and Letters the taint letters of all
	// modules that /proc/modules lists.
	Taint   uint64 `json:"taint,omitempty"`
	Letters string `json:"letters,omitempty"`
}

// HiddenModule is a module that one of the lists leaves out.
type HiddenModule struct {
	Name string `json:"name"`
	// Where is "sys" for a live one that only /sys/module has, "proc" for one
	// that only /proc/modules has, and "sym" for one that only has symbols.
	Where string `json:"where"`
}

const maxHiddenModules = 200

// CompareModules compares the kernel's lists of loaded modules.
func CompareModules(ctx context.Context, t transport.Transport) (*ModuleView, error) {
	out, err := runOK(ctx, t, transport.ModuleView())
	if out == nil {
		return nil, err
	}
	v, perr := ParseModuleView(out)
	return v, errors.Join(err, perr)
}

// ParseModuleView parses the output of the script. Lines that do not fit are
// skipped. A kernel without modules, or without /sys, holds for every scan of
// such a host and is no error.
func ParseModuleView(out []byte) (*ModuleView, error) {
	v := &ModuleView{}
	ended := false
	eachLine(out, func(line string) bool {
		if line == "#END" {
			ended = true
			return false
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			return true
		}
		switch {
		// A rootkit chooses its name, so an odd one must not hide it.
		case f[0] == "hidden" && (f[1] == "sys" || f[1] == "proc" || f[1] == "sym") && f[2] != "" && len(v.Hidden) < maxHiddenModules:
			name := clean(f[2])
			if r := []rune(name); len(r) > 64 {
				name = string(r[:64])
			}
			v.Hidden = append(v.Hidden, HiddenModule{Name: name, Where: f[1]})
		case f[0] == "taint":
			if n, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				v.Taint = n
			}
			for _, r := range f[2] {
				if r >= 'A' && r <= 'Z' && !strings.ContainsRune(v.Letters, r) {
					v.Letters += string(r)
				}
			}
		}
		return true
	})
	if !ended {
		return v, errors.New("comparing the kernel's lists of modules did not finish")
	}
	return v, nil
}
