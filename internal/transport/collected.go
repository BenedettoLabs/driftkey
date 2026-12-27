package transport

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Limits on a collected file. It comes from a host that may be hacked.
const (
	MaxCollectedFile = 64 << 20  // as sent
	maxCollectedSize = 128 << 20 // unpacked
	maxCollectedStep = 100
	maxCollectedLine = 256
)

// Collected is what a file made by the collection script holds.
type Collected struct {
	Started, Ended time.Time
	// OtherScripts says the file was made by the script of another version.
	OtherScripts bool
	pid          int
	steps        map[string]Result
}

var (
	errNotCollected = errors.New("this is not a file made by Driftkey's collection script")
	errCutShort     = errors.New("the file is incomplete: the script did not finish, or copying the file was cut off")
	errCollectedBig = errors.New("the file is too large to be one made by Driftkey's collection script")
	stepNameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// capReader fails once more than left bytes were read.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, errCollectedBig
	}
	return n, err
}

// ReadCollected reads a file made by the collection script. Everything in it
// is hostile: lengths are checked against limits before anything is kept, and
// results are only ever looked up by the names of Driftkey's own commands.
func ReadCollected(r io.Reader) (*Collected, error) {
	c, err := readCollected(r)
	switch {
	case errors.Is(err, errCollectedBig):
		return nil, errCollectedBig // not as wrapped by gzip
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return nil, errCutShort
	case errors.Is(err, gzip.ErrHeader), errors.Is(err, gzip.ErrChecksum):
		return nil, errors.New("the file is damaged; copy it again and compare its SHA-256")
	}
	return c, err
}

func readCollected(r io.Reader) (*Collected, error) {
	in := bufio.NewReader(&capReader{r, MaxCollectedFile})
	var unpacked io.Reader = in
	if magic, err := in.Peek(2); err != nil {
		return nil, errNotCollected
	} else if magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(in)
		if err != nil {
			return nil, err
		}
		unpacked = zr
	}
	br := bufio.NewReaderSize(&capReader{unpacked, maxCollectedSize}, 32<<10)

	first, err := collectedLine(br, "driftkey-collect", 1)
	if errors.Is(err, errCollectedBig) {
		return nil, err
	}
	if err != nil {
		return nil, errNotCollected
	}
	if v, err := strconv.Atoi(first[0]); err != nil || v < 1 {
		return nil, errNotCollected
	} else if v != collectFormat {
		return nil, fmt.Errorf("the file has format %d and this Driftkey reads format %d; make the script again with this Driftkey (driftkey collect-script) and run that one, or update Driftkey", v, collectFormat)
	}
	c := &Collected{steps: map[string]Result{}}
	f, err := collectedLine(br, "scripts", 1)
	if err != nil {
		return nil, err
	}
	c.OtherScripts = f[0] != collectSum() && f[0] != winCollectSum()
	if f, err = collectedLine(br, "time", 1); err != nil {
		return nil, err
	}
	if c.Started, err = epoch(f[0]); err != nil {
		return nil, err
	}
	if f, err = collectedLine(br, "pid", 1); err != nil {
		return nil, err
	}
	if c.pid, err = strconv.Atoi(f[0]); err != nil || c.pid < 1 {
		return nil, errNotCollected
	}

	known := map[string]bool{}
	for _, cmd := range collectCommands() {
		known[cmd.id] = true
	}
	for _, s := range winCollectSteps() {
		known[s.id] = true
	}
	seen := map[string]bool{}
	for {
		word, f, err := anyLine(br)
		if err != nil {
			return nil, err
		}
		if word == "end" && len(f) == 2 {
			if n, err := strconv.Atoi(f[0]); err != nil || n != len(seen) {
				return nil, errCutShort
			}
			if c.Ended, err = epoch(f[1]); err != nil {
				return nil, err
			}
			break
		}
		if word != "step" || len(f) != 4 || !stepNameRe.MatchString(f[0]) {
			return nil, errNotCollected
		}
		name := f[0]
		if seen[name] {
			return nil, fmt.Errorf("the file has the step %s twice; it was not written by Driftkey's collection script", name)
		}
		if seen[name] = true; len(seen) > maxCollectedStep {
			return nil, errCollectedBig
		}
		code, err := sizeField(f[1], 255)
		if err != nil {
			return nil, err
		}
		outLen, err := sizeField(f[2], MaxOutput+1)
		if err != nil {
			return nil, err
		}
		errLen, err := sizeField(f[3], maxStderr)
		if err != nil {
			return nil, err
		}
		res := Result{ExitCode: code}
		if res.Stdout, err = block(br, outLen, known[name]); err != nil {
			return nil, err
		}
		if res.Stderr, err = block(br, errLen, known[name]); err != nil {
			return nil, err
		}
		if len(res.Stdout) > MaxOutput {
			res.Stdout, res.Truncated = res.Stdout[:MaxOutput], true
		}
		if known[name] { // another version's step may have a name of its own
			c.steps[name] = res
		}
	}
	if _, err := br.ReadByte(); err == nil {
		return nil, errNotCollected
	} else if err != io.EOF {
		return nil, err
	}
	return c, nil
}

// collectedLine reads a line that must be word and n fields.
func collectedLine(br *bufio.Reader, word string, n int) ([]string, error) {
	got, f, err := anyLine(br)
	if err == nil && (got != word || len(f) != n) {
		err = errNotCollected
	}
	return f, err
}

func anyLine(br *bufio.Reader) (string, []string, error) {
	line, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(line) > maxCollectedLine {
		return "", nil, errNotCollected
	}
	if err != nil {
		return "", nil, err
	}
	f := strings.Split(string(line[:len(line)-1]), " ")
	return f[0], f[1:], nil
}

func sizeField(s string, most int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, errNotCollected
	}
	if n > most {
		return 0, errCollectedBig
	}
	return n, nil
}

func epoch(s string) (time.Time, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > 1<<40 {
		return time.Time{}, errors.New("the file does not say when it was made")
	}
	return time.Unix(n, 0).UTC(), nil
}

// block reads n bytes and the line end after them. The memory it takes grows
// with what is really there, not with the length the file claims.
func block(br *bufio.Reader, n int, keep bool) ([]byte, error) {
	var buf bytes.Buffer
	var to io.Writer = &buf
	if !keep {
		to = io.Discard
	}
	if _, err := io.CopyN(to, br, int64(n)); err != nil {
		return nil, err
	}
	if b, err := br.ReadByte(); err != nil {
		return nil, err
	} else if b != '\n' {
		return nil, errNotCollected
	}
	return buf.Bytes(), nil
}

// Transport answers a scan's commands from the file.
func (c *Collected) Transport() Transport {
	if p, ok := c.steps[WindowsProbe().id]; ok {
		o, _ := ParseWindows(p.Stdout) // what did arrive will do
		return &winReplay{replay{c: c, os: windowsInfo(o)}}
	}
	r := &replay{c: c, os: unameInfo(c.steps[Uname().id].Stdout)}
	r.os.Root = strings.TrimSpace(string(c.steps[UserID().id].Stdout)) == "0"
	return r
}

type replay struct {
	c  *Collected
	os OSInfo
}

func (r *replay) OS() OSInfo   { return r.os }
func (r *replay) Close() error { return nil }

func (r *replay) Run(ctx context.Context, cmd Command) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	res, ok := r.c.steps[cmd.id]
	if !ok {
		return Result{}, fmt.Errorf("%s: not in the collected file", cmd.id)
	}
	return res, nil
}

// Own is the collection script and what it started.
func (r *replay) Own() Own {
	if r.c.pid < 2 { // the main process of a container
		return Own{}
	}
	return Own{Tree: []int{r.c.pid}}
}
