// Command helper stands in for an attacker's program in the Windows attack
// tests. It waits, and on request listens or starts a shell that waits. It
// ends by itself after ten minutes.
package main

import (
	"net"
	"os"
	"os/exec"
	"time"
)

func main() {
	time.AfterFunc(10*time.Minute, func() { os.Exit(0) })
	if len(os.Args) > 2 && os.Args[1] == "listen" {
		l, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			os.Exit(1)
		}
		for {
			if _, err := l.Accept(); err != nil {
				os.Exit(1)
			}
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "shell" {
		_ = exec.Command("cmd.exe", "/c", "ping -n 600 127.0.0.1 >nul").Run()
	}
	select {}
}
