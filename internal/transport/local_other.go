//go:build !unix

package transport

import (
	"io/fs"
	"os/exec"
)

// OpenLocal refuses to scan these systems, so neither is used there.

func ownGroup(*exec.Cmd) {}

func fileOwner(fs.FileInfo) (uid int, ok bool) { return 0, false }
