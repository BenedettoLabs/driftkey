package sweep

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Limits on what is returned. Every host with a match is always listed.
const (
	// MaxPerHost is the most places listed for one indicator on one host.
	MaxPerHost = 20
	// MaxPerIndicator is the most places listed for one indicator, though
	// every matching host keeps at least one.
	MaxPerIndicator = 300
	maxSightings    = 10000
)

// NotSeen is what a miss says. It is not a statement that a host is clean.
const NotSeen = "not seen in stored scans"

// Sighting is one place an indicator was seen on one host.
type Sighting struct {
	Host  string `json:"host"`
	Kind  string `json:"kind"`
	Where string `json:"where"`
	// FirstSeen and LastSeen are scan times. LastSeen is zero when only the
	// host's baseline remembers it.
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	InLatest  bool      `json:"in_latest_scan"`
	// BaselineOnly means the scans that held it have had their details
	// removed, so it comes from the host's baseline.
	BaselineOnly bool `json:"baseline_only,omitempty"`
}

// Match is the answer for one indicator.
type Match struct {
	Indicator
	// Summary is "seen on N hosts" or NotSeen.
	Summary   string     `json:"summary"`
	Hosts     []string   `json:"hosts"`
	Sightings []Sighting `json:"sightings"`
	// Capped means more places matched than are listed.
	Capped bool `json:"capped,omitempty"`
}

// Result is a sweep's answer.
type Result struct {
	Indicators []*Match   `json:"indicators"`
	Unusable   []Unusable `json:"not_searched,omitempty"`
	// Hosts are the hosts that had something stored to search.
	Hosts []string `json:"hosts_searched"`
	// NoScan are known hosts with no successful scan.
	NoScan []string `json:"hosts_without_a_scan,omitempty"`
	// Partial are hosts whose latest scan could not collect everything.
	Partial []string `json:"hosts_with_partial_latest_scan,omitempty"`
	// NoDetails are hosts whose latest scan has no stored details.
	NoDetails []string `json:"hosts_without_latest_scan_details,omitempty"`
	// OldestScan is the oldest scan whose details are still stored.
	OldestScan time.Time `json:"oldest_scan_available,omitzero"`
	Scans      int       `json:"scans_searched"`
	Pruned     int       `json:"scans_without_details,omitempty"`
	Unreadable int       `json:"scans_unreadable,omitempty"`
}

// Matched reports whether any indicator was seen.
func (r *Result) Matched() bool {
	for _, m := range r.Indicators {
		if len(m.Hosts) > 0 {
			return true
		}
	}
	return false
}

// tally is one indicator's sightings on the host being searched.
type tally struct {
	at    map[[2]string]int // kind and where, to the index in Sightings
	count int
}

// Run searches every stored scan, host by host, newest first.
func Run(ctx context.Context, st *store.Store, in Input) (*Result, error) {
	res := &Result{Indicators: []*Match{}, Unusable: in.Unusable, Hosts: []string{}}
	for _, x := range in.Indicators {
		res.Indicators = append(res.Indicators, &Match{Indicator: x, Summary: NotSeen, Hosts: []string{}, Sightings: []Sighting{}})
	}
	if len(in.Indicators) == 0 {
		return res, nil
	}
	m := newMatcher(in.Indicators)
	hosts, err := st.AllHosts(ctx)
	if err != nil {
		return nil, err
	}
	total := 0
	for _, h := range hosts {
		scans, err := st.ScanIndexes(ctx, h.ID)
		if err != nil {
			return nil, err
		}
		items, err := st.Baseline(ctx, h.ID, "", "")
		if err != nil {
			return nil, err
		}
		host := clean(h.Target)
		if len(scans) == 0 && len(items) == 0 {
			res.NoScan = append(res.NoScan, host)
			continue
		}
		res.Hosts = append(res.Hosts, host)

		tallies := map[int]*tally{}
		// add returns the sighting for f, or nil once a cap is reached.
		add := func(f found) (*Sighting, bool) {
			match := res.Indicators[f.ind]
			t := tallies[f.ind]
			if t == nil {
				t = &tally{at: map[[2]string]int{}}
				tallies[f.ind] = t
				match.Hosts = append(match.Hosts, host)
			}
			key := [2]string{f.kind, f.where}
			if i, ok := t.at[key]; ok {
				return &match.Sightings[i], false
			}
			first := t.count == 0
			if t.count >= MaxPerHost || !first && (len(match.Sightings) >= MaxPerIndicator || total >= maxSightings) {
				match.Capped = true
				return nil, false
			}
			t.count++
			total++
			t.at[key] = len(match.Sightings)
			match.Sightings = append(match.Sightings, Sighting{Host: host, Kind: f.kind, Where: f.where})
			return &match.Sightings[len(match.Sightings)-1], true
		}

		times := map[int64]time.Time{}
		for _, sc := range scans {
			times[sc.ID] = sc.StartedAt
		}
		if len(scans) > 0 && scans[0].Partial {
			res.Partial = append(res.Partial, host)
		}
		err = eachScan(ctx, st, scans, func(n int, sc store.ScanIndex, facts *collect.Facts, unreadable bool) {
			latest := n == 0
			switch {
			case unreadable:
				res.Unreadable++
			case facts == nil:
				res.Pruned++
			}
			if facts == nil {
				if latest {
					res.NoDetails = append(res.NoDetails, host)
				}
				return
			}
			res.Scans++
			if res.OldestScan.IsZero() || sc.StartedAt.Before(res.OldestScan) {
				res.OldestScan = sc.StartedAt
			}
			for _, f := range matchFacts(m, facts) {
				s, _ := add(f)
				if s == nil {
					continue
				}
				if s.LastSeen.IsZero() {
					s.LastSeen = sc.StartedAt
				}
				s.FirstSeen = sc.StartedAt
				s.InLatest = s.InLatest || latest
			}
		})
		if err != nil {
			return nil, err
		}

		c := newCollector()
		for _, it := range items {
			c.out = c.out[:0]
			matchItem(m, c, it)
			for _, f := range c.out {
				seen := times[it.FirstSeenScan]
				s, isNew := add(f)
				if s == nil {
					continue
				}
				if isNew {
					s.BaselineOnly, s.FirstSeen = true, seen
				} else if !seen.IsZero() && seen.Before(s.FirstSeen) {
					s.FirstSeen = seen
				}
			}
		}
	}
	for _, match := range res.Indicators {
		if n := len(match.Hosts); n == 1 {
			match.Summary = "seen on 1 host"
		} else if n > 1 {
			match.Summary = fmt.Sprintf("seen on %d hosts", n)
		}
	}
	return res, nil
}

// eachScan reads the scans and calls fn for each, in order. Only a few are
// held at a time: they are read one by one and decoded side by side, which
// is where the time goes.
func eachScan(ctx context.Context, st *store.Store, scans []store.ScanIndex, fn func(int, store.ScanIndex, *collect.Facts, bool)) error {
	ahead := min(runtime.GOMAXPROCS(0), 4)
	raws := make([]json.RawMessage, ahead)
	facts := make([]*collect.Facts, ahead)
	bad := make([]bool, ahead)
	for from := 0; from < len(scans); from += ahead {
		batch := scans[from:min(from+ahead, len(scans))]
		var wg sync.WaitGroup
		for i, sc := range batch {
			if err := ctx.Err(); err != nil {
				wg.Wait()
				return err
			}
			raws[i], facts[i], bad[i] = nil, nil, false
			if !sc.HasFacts {
				continue
			}
			var err error
			raws[i], err = st.ScanFacts(ctx, sc.ID)
			if errors.Is(err, store.ErrBadFacts) {
				bad[i] = true
				continue
			}
			if err != nil {
				wg.Wait()
				return err
			}
			if raws[i] == nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				f := &collect.Facts{}
				if json.Unmarshal(raws[i], f) != nil {
					bad[i] = true
				} else {
					facts[i] = f
				}
				raws[i] = nil
			}()
		}
		wg.Wait()
		for i, sc := range batch {
			fn(from+i, sc, facts[i], bad[i])
			facts[i] = nil
		}
	}
	return ctx.Err()
}

// clean makes a stored or typed value safe to print: hosts write them.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
}
