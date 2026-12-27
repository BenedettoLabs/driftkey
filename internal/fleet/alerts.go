package fleet

import (
	"fmt"
	"strings"
)

// AlertKinds says in a few words what each of Driftkey's checks looks for, so
// that a model can search alerts by check instead of guessing their titles.
var AlertKinds = []struct{ ID, What string }{
	{"L1", "login after many wrong passwords"},
	{"L2", "logging, auditd or shell history switched off"},
	{"L3", "login records erased"},
	{"P1", "running program whose file was deleted"},
	{"P2", "program running from /tmp, /dev/shm or a hidden folder"},
	{"P3", "shell or download tool started by a web or database server"},
	{"P4", "program disguised as a kernel thread"},
	{"P5", "reverse shell"},
	{"P6", "debugger attached to a process"},
	{"P7", "library loaded from an odd place"},
	{"P8", "process started with LD_PRELOAD"},
	{"P9", "process hidden from ps"},
	{"P10", "program that reads network traffic"},
	{"P11", "code injected into a process"},
	{"W1", "Windows: program running from a temporary or public folder"},
	{"W2", "Windows: program with the name of a system program in the wrong folder"},
	{"W3", "Windows: shell started by a web server, database or Office program"},
	{"W4", "Windows: harmful or encoded PowerShell command"},
	{"W5", "Windows: WMI event subscription that runs a command"},
	{"W6", "Windows: scheduled task with a suspicious command"},
	{"W7", "Windows: service with a suspicious program or unsigned library"},
	{"W8", "Windows: suspicious program or script that starts at logon"},
	{"W9", "Windows: logon shell, sticky keys or other program replaced"},
	{"W10", "Windows: Defender off or told to skip a wide area"},
	{"W11", "Windows: event log erased"},
	{"W12", "Windows: logon after many wrong passwords"},
	{"W13", "Windows: unsigned driver, or one from an odd folder"},
	{"W14", "Windows: shell with a network connection, as a remote shell has"},
	{"N1", "new open port"},
	{"S1", "new scheduled job"},
	{"S2", "new or changed service, timer or drop-in"},
	{"S3", "new SSH key"},
	{"S4", "changed shell startup file, or new Windows logon entry"},
	{"S5", "library in /etc/ld.so.preload"},
	{"S6", "new kernel module or Windows driver"},
	{"S7", "changed PAM, SSH server or other system file"},
	{"S8", "system program replaced"},
	{"S9", "program in a system folder that no package installed"},
	{"S10", "file locked against removal"},
	{"S11", "hidden kernel module"},
	{"A1", "new account"},
	{"A2", "new sudo rule"},
	{"A3", "set-user-id program in an odd place"},
	{"X1", "program never seen before on the host"},
	{"K1", "pod that got out of its container"},
	{"K2", "container with power over its host"},
	{"K3", "pod the node starts by itself"},
	{"K4", "kubelet open without a login"},
	{"K5", "readable cluster credentials"},
	{"K6", "changed container network plugin"},
}

// AlertList is AlertKinds on one line, for prompts.
func AlertList() string {
	var out []string
	for _, a := range AlertKinds {
		out = append(out, fmt.Sprintf("%s %s", a.ID, a.What))
	}
	return strings.Join(out, "; ")
}
