package scan

// Hosts Driftkey cannot reach are collected by a script and imported as a
// file; see docs/OFFLINE.md. An import goes through the same collectors,
// checks and baseline as a scan, with the file answering the commands.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// ErrImported is why nothing can be run on a host imported from a file.
var ErrImported = errors.New("this host was imported from a file; to update it, run the collection script there again and import the new file")

// notImportedYet is ErrImported for a name nothing was imported under.
type notImportedYet string

func (n notImportedYet) Error() string {
	return fmt.Sprintf("names that start with %q are for hosts imported from a file, and there is none named %q; for an SSH host named \"file\", write user@%[2]s", transport.ImportPrefix, string(n))
}

func (notImportedYet) Unwrap() error { return ErrImported }

func importedError(ctx context.Context, st *store.Store, name string) error {
	if st != nil {
		if _, err := st.HostByTarget(ctx, name); errors.Is(err, store.ErrNotFound) {
			return notImportedYet(name)
		}
	}
	return ErrImported
}

// sameName is ErrNeedName for a file that names a host imported before. A
// hacked host can write any name, and would change that one's baseline.
type sameName string

func (n sameName) Error() string {
	return fmt.Sprintf("the file says it is from %[1]s, which you already have, but a file can say anything; if it is from that server, give the host the name %[1]s yourself", string(n))
}

func (sameName) Unwrap() error { return ErrNeedName }

// ImportOptions configures an import.
type ImportOptions struct {
	Store *store.Store
	// Name replaces the host name in the file.
	Name string
	// ReviewAll is as for a scan.
	ReviewAll bool
	// Now is the present; the zero value asks the clock.
	Now time.Time
}

var importNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// firstFormat is before the first collection script was made.
var firstFormat = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// clockSlack is how far a host's clock may be ahead of this one.
const clockSlack = 10 * time.Minute

// importing keeps two imports of one host from passing the age check together.
var importing sync.Mutex

// Import reads a file made by the collection script and processes it as a scan
// of the host "file:<name>". Notes are for the person who imported it.
func Import(ctx context.Context, r io.Reader, o ImportOptions) (res *Result, notes []string, err error) {
	c, err := transport.ReadCollected(r)
	if err != nil {
		return nil, nil, err
	}
	t := c.Transport()
	target, err := importName(o.Name, t.OS().Hostname)
	if err != nil {
		return nil, nil, err
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	at := c.Started
	stamp := at.Format("2006-01-02 15:04 UTC")
	if at.Before(firstFormat) || at.After(o.Now.Add(clockSlack)) {
		return nil, nil, fmt.Errorf("the file says it was collected at %s, which cannot be right; set the clock of that host and run the script again", stamp)
	}
	importing.Lock()
	defer importing.Unlock()
	if o.Store != nil {
		if err := o.Store.RoomFor(ctx, target); err != nil {
			return nil, nil, err
		}
		h, err := o.Store.HostByTarget(ctx, target)
		switch hostname := t.OS().Hostname; {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return nil, nil, err
		case !at.After(h.LastScanAt):
			return nil, nil, fmt.Errorf("the file was collected at %s, and %s already has data from %s; import only newer files, or give another name if this is another host",
				stamp, target, h.LastScanAt.UTC().Format("2006-01-02 15:04 UTC"))
		case strings.TrimSpace(o.Name) == "":
			return nil, nil, sameName(strings.TrimPrefix(target, transport.ImportPrefix))
		case h.Hostname != "" && h.Hostname != hostname:
			notes = append(notes, fmt.Sprintf("The host name in this file is %q, and in the one before it was %q. Make sure that both are from the same server.", hostname, h.Hostname))
		}
	}
	if c.OtherScripts {
		notes = append(notes, "This file was made by the script of another Driftkey version. If something looks missing or new, make the script again with this version and collect once more.")
	}

	facts, errs := collect.AllWith(ctx, t, collect.Options{})
	if err := ctx.Err(); err != nil {
		// Half of it kept would make the same file too old to import again.
		return nil, nil, err
	}
	facts = collect.WithoutOwn(facts, t)
	facts.CollectedAt = at
	res, err = Process(ctx, o.Store, Meta{Target: target, StartedAt: at, Took: min(max(c.Ended.Sub(at), time.Millisecond), 24*time.Hour), ReviewAll: o.ReviewAll}, facts, errs)
	return res, notes, err
}

// importName picks the name of an imported host. The one in the file is only
// used when it can tell hosts apart and is safe to show and type.
func importName(given, hostname string) (string, error) {
	given = strings.TrimPrefix(strings.TrimSpace(given), transport.ImportPrefix)
	switch {
	case given != "" && !importNameRe.MatchString(given):
		return "", errors.New("the name may use letters, numbers, dots, dashes and underscores")
	case given != "":
		return transport.ImportPrefix + given, nil
	case !importNameRe.MatchString(hostname) || strings.HasPrefix(hostname, "localhost"):
		return "", ErrNeedName
	}
	return transport.ImportPrefix + hostname, nil
}

// ErrNeedName means the file has no usable host name.
var ErrNeedName = errors.New("the file has no host name Driftkey can use; give the host a name yourself")
