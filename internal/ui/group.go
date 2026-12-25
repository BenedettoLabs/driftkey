package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Alerts from different hosts are one group when they say the same thing:
// the same check, finding key and evidence. Only values that differ between
// two runs of the very same program are ignored, so anything that differs
// in substance (file content, command line, remote address, owner) keeps
// hosts apart.

var volatileEvidence = map[string]bool{
	"pid": true, "ppid": true, "parent_pid": true, "fd0": true, "fd1": true, "fd2": true,
	baseline.EvidenceInstalled: true, baseline.EvidenceGroup: true,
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

// undecided returns the fingerprints of a host's items that wait for a
// decision. Read before the alerts, they show whether a scan changed an item
// between reading the alerts and saving a decision on them.
func (s *Server) undecided(ctx context.Context, hostID int64) (map[string]string, error) {
	items, err := s.opts.Store.ReviewItems(ctx, hostID)
	return fingerprints(items), err
}

// notAccepted is undecided with the items a person marked suspicious, which
// can still be accepted later.
func (s *Server) notAccepted(ctx context.Context, hostID int64) (map[string]string, error) {
	items, err := s.opts.Store.Baseline(ctx, hostID, "", "")
	items = slices.DeleteFunc(items, func(it store.Item) bool { return it.Status == store.StatusAccepted })
	return fingerprints(items), err
}

func fingerprints(items []store.Item) map[string]string {
	out := make(map[string]string, len(items))
	for _, it := range items {
		out[it.Kind+"\x00"+it.Key] = it.Fingerprint()
	}
	return out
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
	wanted := map[string]bool{}
	seen := map[string]map[string]string{}
	for _, t := range req.Targets {
		wanted[t] = true
		if h, err := s.opts.Store.HostByTarget(r.Context(), t); err == nil {
			if seen[t], err = s.notAccepted(r.Context(), h.ID); err != nil {
				return storeError(err)
			}
		}
	}
	as, err := s.opts.Store.Alerts(r.Context())
	if err != nil {
		return http.StatusInternalServerError, apiError("read alerts: " + err.Error())
	}
	items := map[string][]store.Decision{}
	for _, a := range as {
		if wanted[a.Target] && a.ItemKind != "" && a.ItemKey != "" && groupID(a) == req.Group && seen[a.Target][a.ItemKind+"\x00"+a.ItemKey] != "" {
			items[a.Target] = append(items[a.Target], store.Decision{Kind: a.ItemKind, Key: a.ItemKey, Status: req.Status, Seen: seen[a.Target][a.ItemKind+"\x00"+a.ItemKey]})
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

// handleInstallDecision accepts what one installation changed on one host:
// {target, install, groups}, with the alert groups the person was shown. Only
// alerts that are still the same, undecided and part of that installation are
// accepted; anything serious never is (see baseline.Installs).
func (s *Server) handleInstallDecision(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Target  string   `json:"target"`
		Install string   `json:"install"`
		Groups  []string `json:"groups"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if req.Target == "" || req.Install == "" || len(req.Groups) == 0 || len(req.Groups) > maxDecisionCount {
		return http.StatusBadRequest, apiError("body must be {\"target\",\"install\",\"groups\"}")
	}
	h, err := s.opts.Store.HostByTarget(r.Context(), req.Target)
	if err != nil {
		return http.StatusNotFound, apiError("no such host")
	}
	seen, err := s.undecided(r.Context(), h.ID)
	if err != nil {
		return storeError(err)
	}
	as, err := s.opts.Store.Alerts(r.Context())
	if err != nil {
		return storeError(err)
	}
	claims, err := scan.FleetClaims(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	shown := map[string]bool{}
	for _, g := range req.Groups {
		shown[g] = true
	}
	var ds []store.Decision
	for _, a := range as {
		if a.Target != req.Target || a.Evidence[baseline.EvidenceGroup] != req.Install || a.BaselineStatus != store.FindingNew || a.ItemKey == "" ||
			checks.Severity(a.Severity).Rank() >= checks.High.Rank() || claims.Incident(a.Target, a.ItemKind, a.ItemKey) != "" {
			continue
		}
		if id := groupID(a); shown[id] && seen[a.ItemKind+"\x00"+a.ItemKey] != "" {
			delete(shown, id)
			ds = append(ds, store.Decision{Kind: a.ItemKind, Key: a.ItemKey, Status: store.StatusAccepted, Seen: seen[a.ItemKind+"\x00"+a.ItemKey]})
		}
	}
	if len(ds) > 0 {
		if err := s.opts.Store.Decide(r.Context(), h.ID, ds); err != nil {
			return storeError(err)
		}
	}
	return http.StatusOK, map[string]any{"updated": len(ds), "skipped": len(shown)}
}
