package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Alerts from different hosts are one group when they say the same thing:
// the same check, finding key and evidence. Only values that differ between
// two runs of the very same program are ignored, so anything that differs
// in substance (file content, command line, remote address, owner) keeps
// hosts apart.

var volatileEvidence = map[string]bool{
	"pid": true, "ppid": true, "parent_pid": true, "fd0": true, "fd1": true, "fd2": true,
}

func groupID(a store.Alert) string {
	ev := map[string]string{}
	for k, v := range a.Evidence {
		if volatileEvidence[k] {
			continue
		}
		// The local end of a connection has a random port; keep the remote.
		if k == "connection" {
			if _, remote, ok := strings.Cut(v, " -> "); ok {
				v = remote
			}
		}
		ev[k] = v
	}
	// encoding/json writes map keys in order, so this is stable.
	b, _ := json.Marshal([]any{a.CheckID, a.Key, a.Severity, a.ItemKind, a.ItemKey, ev})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// handleGroupDecision applies one triage decision to the named hosts of an
// alert group: {group, status, targets}. Each host is decided only if it
// still reports that same alert; the others are returned as skipped.
func (s *Server) handleGroupDecision(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxDecisionBody))
	dec.DisallowUnknownFields()
	var req struct {
		Group   string   `json:"group"`
		Status  string   `json:"status"`
		Targets []string `json:"targets"`
	}
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return http.StatusRequestEntityTooLarge, apiError("request body is larger than 1 MiB")
		}
		return http.StatusBadRequest, apiError("body must be {\"group\",\"status\",\"targets\"}: " + err.Error())
	}
	if _, err := dec.Token(); err != io.EOF {
		return http.StatusBadRequest, apiError("unexpected data after the JSON object")
	}
	switch {
	case req.Group == "":
		return http.StatusBadRequest, apiError("missing group")
	case req.Status != store.StatusAccepted && req.Status != store.StatusSuspicious:
		return http.StatusBadRequest, apiError("status must be accepted or suspicious")
	case len(req.Targets) == 0 || len(req.Targets) > maxDecisionCount:
		return http.StatusBadRequest, apiError(fmt.Sprintf("send between 1 and %d targets", maxDecisionCount))
	}
	as, err := s.opts.Store.Alerts(r.Context())
	if err != nil {
		return http.StatusInternalServerError, apiError("read alerts: " + err.Error())
	}
	wanted := map[string]bool{}
	for _, t := range req.Targets {
		wanted[t] = true
	}
	items := map[string][]store.Decision{}
	for _, a := range as {
		if wanted[a.Target] && a.ItemKind != "" && a.ItemKey != "" && groupID(a) == req.Group {
			items[a.Target] = append(items[a.Target], store.Decision{Kind: a.ItemKind, Key: a.ItemKey, Status: req.Status})
		}
	}
	updated, skipped := []string{}, []string{}
	for target := range wanted {
		ds, ok := items[target]
		if ok {
			h, err := s.opts.Store.HostByTarget(r.Context(), target)
			if err == nil {
				err = s.opts.Store.Decide(r.Context(), h.ID, ds)
			}
			ok = err == nil
		}
		if ok {
			updated = append(updated, target)
		} else {
			skipped = append(skipped, target)
		}
	}
	sort.Strings(updated)
	sort.Strings(skipped)
	return http.StatusOK, map[string]any{"updated": updated, "skipped": skipped}
}
