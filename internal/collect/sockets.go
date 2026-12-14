package collect

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Socket is one TCP or UDP socket from `ss`.
type Socket struct {
	Proto     string       `json:"proto"`
	State     string       `json:"state"`
	LocalAddr string       `json:"local_addr"`
	LocalPort int          `json:"local_port"` // 0 for "*"
	PeerAddr  string       `json:"peer_addr"`
	PeerPort  int          `json:"peer_port"` // 0 for "*"
	Procs     []SocketProc `json:"procs,omitempty"`
}

// SocketProc is one process holding a socket.
type SocketProc struct {
	Name string `json:"name"`
	PID  int    `json:"pid"`
	FD   int    `json:"fd"`
}

// Sockets lists TCP and UDP sockets.
func Sockets(ctx context.Context, t transport.Transport) ([]Socket, error) {
	out, err := runOK(ctx, t, transport.Sockets())
	if out == nil {
		return nil, err
	}
	socks, perr := ParseSockets(out)
	return socks, errors.Join(err, perr)
}

var sockProcRe = regexp.MustCompile(`\("((?:[^"\\]|\\.)*)",pid=(\d+),fd=(\d+)\)`)

// ParseSockets parses `ss -tunap` or `netstat -tunap` output. Lines it cannot read are skipped;
// an error is returned only when there was output and none of it parsed.
func ParseSockets(out []byte) ([]Socket, error) {
	var socks []Socket
	lines := 0
	eachLine(out, func(line string) bool {
		if strings.TrimSpace(line) == "" {
			return true
		}
		if lines++; len(socks) >= maxRecords {
			return false
		}
		rest := line
		var users string
		if i := strings.Index(line, "users:("); i >= 0 {
			rest, users = line[:i], line[i:]
		}
		f := strings.Fields(rest)
		if s, ok := netstatSocket(f); ok {
			socks = append(socks, s)
			return true
		}
		if len(f) < 6 {
			return true
		}
		la, lp, ok1 := splitAddrPort(f[4])
		pa, pp, ok2 := splitAddrPort(f[5])
		if !ok1 || !ok2 {
			return true
		}
		s := Socket{Proto: clean(f[0]), State: clean(f[1]), LocalAddr: la, LocalPort: lp, PeerAddr: pa, PeerPort: pp}
		for _, m := range sockProcRe.FindAllStringSubmatch(users, 64) {
			pid, e1 := strconv.Atoi(m[2])
			fd, e2 := strconv.Atoi(m[3])
			if e1 == nil && e2 == nil {
				s.Procs = append(s.Procs, SocketProc{Name: clean(m[1]), PID: pid, FD: fd})
			}
		}
		if len(s.Procs) == 0 {
			// ss before 4.x prints ("name",pid,fd) without the labels.
			for _, m := range oldSockProcRe.FindAllStringSubmatch(users, 64) {
				pid, e1 := strconv.Atoi(m[2])
				fd, e2 := strconv.Atoi(m[3])
				if e1 == nil && e2 == nil {
					s.Procs = append(s.Procs, SocketProc{Name: clean(m[1]), PID: pid, FD: fd})
				}
			}
		}
		socks = append(socks, s)
		return true
	})
	if lines > 0 && len(socks) == 0 {
		return nil, errors.New("unrecognized ss output")
	}
	return socks, nil
}

var oldSockProcRe = regexp.MustCompile(`\("((?:[^"\\]|\\.)*)",(\d+),(\d+)\)`)

var netstatStates = map[string]string{
	"LISTEN": "LISTEN", "ESTABLISHED": "ESTAB", "SYN_SENT": "SYN-SENT", "SYN_RECV": "SYN-RECV",
	"TIME_WAIT": "TIME-WAIT", "CLOSE_WAIT": "CLOSE-WAIT", "FIN_WAIT1": "FIN-WAIT-1", "FIN_WAIT2": "FIN-WAIT-2",
	"LAST_ACK": "LAST-ACK", "CLOSING": "CLOSING", "CLOSE": "UNCONN",
}

// netstatSocket reads one netstat line, "proto recvq sendq local peer
// [state] pid/name", using ss's state names so checks see one vocabulary.
func netstatSocket(f []string) (Socket, bool) {
	if len(f) < 5 {
		return Socket{}, false
	}
	proto := strings.TrimSuffix(f[0], "6")
	if proto != "tcp" && proto != "udp" {
		return Socket{}, false
	}
	if _, err := strconv.Atoi(f[1]); err != nil {
		return Socket{}, false // ss has a state here
	}
	la, lp, ok1 := splitAddrPort(f[3])
	pa, pp, ok2 := splitAddrPort(f[4])
	if !ok1 || !ok2 {
		return Socket{}, false
	}
	s := Socket{Proto: proto, State: "UNCONN", LocalAddr: la, LocalPort: lp, PeerAddr: pa, PeerPort: pp}
	rest := f[5:]
	if len(rest) > 0 {
		if st, ok := netstatStates[rest[0]]; ok {
			s.State, rest = st, rest[1:]
		}
	}
	if len(rest) > 0 {
		if id, name, ok := strings.Cut(rest[0], "/"); ok {
			if pid, err := strconv.Atoi(id); err == nil {
				s.Procs = []SocketProc{{Name: clean(strings.TrimSuffix(name, ":")), PID: pid}}
			}
		}
	}
	return s, true
}

// splitAddrPort splits "1.2.3.4:22", "[::]:22", "*:*" and "127.0.0.53%lo:53".
func splitAddrPort(s string) (addr string, port int, ok bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	addr = clean(strings.Trim(s[:i], "[]"))
	switch p := s[i+1:]; p {
	case "*", "":
		return addr, 0, true
	default:
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 65535 {
			return "", 0, false
		}
		return addr, n, true
	}
}
