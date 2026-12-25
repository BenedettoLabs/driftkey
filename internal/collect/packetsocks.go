package collect

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// PacketSocket is a packet or raw socket and one process that holds it.
type PacketSocket struct {
	Kind string `json:"kind"` // "packet" or "raw"
	// Proto is what it receives, as the kernel's hexadecimal number.
	Proto string `json:"proto"`
	// Filter counts the steps of the attached filter, 0 when none is known.
	Filter int `json:"filter,omitempty"`
	// Magic says the filter waits for a number the BPFDoor backdoor uses.
	Magic bool `json:"magic,omitempty"`
	// PID is 0 when no process was found to hold the socket.
	PID  int    `json:"pid,omitempty"`
	Comm string `json:"comm,omitempty"`
	Exe  string `json:"exe,omitempty"`
	// OtherRoot marks a process with a root folder of its own, as in a
	// container.
	OtherRoot bool `json:"other_root,omitempty"`
	// Replaced says a deleted program's path holds a file again.
	Replaced bool `json:"replaced,omitempty"`
}

const maxPacketSocks = 500

// PacketSockets lists the packet and raw sockets and who holds them.
func PacketSockets(ctx context.Context, t transport.Transport) ([]PacketSocket, error) {
	out, err := runOK(ctx, t, transport.PacketSockets())
	if out == nil {
		return nil, err
	}
	list, perr := ParsePacketSockets(out)
	return list, errors.Join(err, perr)
}

// Without root ("#SKIP root") only the scanning account's own are seen. That
// holds for every scan of such a host, so it is no error.
var packetNotes = map[string]string{
	"#SKIP tools":  "packet sockets were not looked at: awk or ls is missing on the host",
	"#CAP sockets": "too many packet and raw sockets, only the first were looked at",
	"#CAP spaces":  "too many network namespaces, packet sockets were read in the first 64",
}

// ParsePacketSockets parses the output of the script. Lines that do not fit
// are skipped.
func ParsePacketSockets(out []byte) ([]PacketSocket, error) {
	var (
		list  []PacketSocket
		errs  []error
		noted = map[string]bool{}
		ended bool
	)
	eachLine(out, func(line string) bool {
		if line == "#END" {
			ended = true
			return false
		}
		if msg := packetNotes[line]; msg != "" && !noted[line] {
			noted[line] = true
			errs = append(errs, errors.New(msg))
			return true
		}
		f := strings.Split(line, "\t")
		if len(f) != 10 || f[0] != "sock" || f[1] != "packet" && f[1] != "raw" || len(list) >= maxPacketSocks {
			return true
		}
		proto := strings.ToLower(f[2])
		pid, err := strconv.Atoi(f[5])
		if err != nil || pid < 0 || !isHex(proto, len(proto)) || proto == "" || len(proto) > 4 {
			return true
		}
		s := PacketSocket{Kind: f[1], Proto: proto, Magic: f[4] == "1", PID: pid, OtherRoot: f[6] == "other", Replaced: f[7] == "1", Comm: clean(f[8]), Exe: clean(f[9])}
		if n, err := strconv.Atoi(f[3]); err == nil && n > 0 && n <= 4096 {
			s.Filter = n
		}
		list = append(list, s)
		return true
	})
	if !ended {
		errs = append(errs, errors.New("the list of packet sockets is incomplete"))
	}
	return list, errors.Join(errs...)
}
