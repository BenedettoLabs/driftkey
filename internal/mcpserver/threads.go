package mcpserver

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Thread is one topic an assistant worked on: the questions asked about it,
// in order, each with its answer and the lookups made for it.
type Thread struct {
	Key string `json:"key"`
	// Title is the assistant's topic title, or else the first question.
	Title  string    `json:"title"`
	Who    string    `json:"who"`
	Client string    `json:"client"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	Asks   []*Ask    `json:"asks"`
	// Outdated means the latest call came from an older Driftkey build
	// still running in the assistant's app.
	Outdated bool `json:"outdated,omitempty"`

	labeled bool
}

// Ask is one question and what the assistant did to answer it.
type Ask struct {
	Question string    `json:"question"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	// Answer is what the assistant saved with save_answer, if it did.
	Answer string `json:"answer,omitempty"`
	Calls  []Call `json:"calls"`
	// NotChecked is what the searches of this ask could not see when they
	// ran. The caller fills it from their results.
	NotChecked []agent.Gap `json:"not_checked,omitempty"`
}

// Call is one lookup; its full result is in the activity log under ID.
type Call struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Tool    string    `json:"tool"`
	Summary string    `json:"summary"`
	Error   string    `json:"error,omitempty"`
	// Review is where a person acts on what the call left waiting.
	Review string `json:"review,omitempty"`
}

// How long a connection's calls keep joining its last topic, and its
// unlabeled lookups its last question. A labeled topic stays open longer:
// an unlabeled call is weak evidence, and older clients give every chat
// the same connection.
const (
	threadGap = 30 * time.Minute
	askGap    = 10 * time.Minute
)

// Threads groups activity (in any order) into topics, newest first.
//
// MCP does not say which conversation a call belongs to (one client process
// often serves many chats), so the assistant labels its calls: thread is a
// topic title kept for follow-ups, question the person's words. Calls with
// the same connection and thread form one topic, and those with the same
// question one ask. Unlabeled calls join the connection's latest topic and
// question if they are recent, or start new ones.
func Threads(acts []store.Activity) []*Thread {
	sort.Slice(acts, func(i, j int) bool { return acts[i].ID < acts[j].ID })
	byKey := map[string]*Thread{}
	last := map[string]*Thread{}
	var out []*Thread
	for _, a := range acts {
		if a.Question == "" || a.Thread == "" {
			// Records from before the fields had their own columns, or
			// from a server that has not been restarted since.
			var in struct {
				Question string `json:"question"`
				Thread   string `json:"thread"`
			}
			if json.Unmarshal(a.Input, &in) == nil {
				if a.Question == "" {
					a.Question = clip(in.Question, 500)
				}
				if a.Thread == "" {
					a.Thread = clip(in.Thread, 120)
				}
			}
		}
		conn := a.Session
		if conn == "" {
			conn = a.Who + "\x00" + a.Client
		}
		var t *Thread
		prev := last[conn]
		recent := prev != nil && a.At.Sub(prev.End) <= threadGap
		if a.Thread == "" && a.Question == "" {
			recent = prev != nil && a.At.Sub(prev.End) <= askGap
		}
		switch {
		case a.Thread != "":
			key := conn + "\x00" + strings.ToLower(a.Thread)
			t = byKey[key]
			if t == nil && recent && !prev.labeled {
				// The assistant named the topic after its first calls.
				t = prev
			}
			if t == nil {
				t = &Thread{}
			}
			t.Key, t.Title, t.labeled = key, a.Thread, true
			byKey[key] = t
		case recent:
			t = prev
		default:
			t = &Thread{Key: conn + "\x00" + strconv.FormatInt(a.ID, 10)}
		}
		if t.Start.IsZero() {
			t.Start, t.Who, t.Client = a.At, a.Who, a.Client
			out = append(out, t)
		}
		t.End = a.At
		last[conn] = t
		addCall(t, a)
	}
	for _, t := range out {
		if t.Title == "" {
			for _, k := range t.Asks {
				if k.Question != "" {
					t.Title = k.Question
					break
				}
			}
		}
		t.Key = shortKey(t.Key)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].End.After(out[j].End) })
	return out
}

func addCall(t *Thread, a store.Activity) {
	q := strings.TrimSpace(a.Question)
	var k *Ask
	var lastAsk *Ask
	if n := len(t.Asks); n > 0 && a.At.Sub(t.Asks[n-1].End) <= askGap {
		lastAsk = t.Asks[n-1]
	}
	if q != "" {
		for _, x := range t.Asks {
			if strings.EqualFold(x.Question, q) {
				k = x
			}
		}
		if k == nil && lastAsk != nil && lastAsk.Question == "" {
			// Unlabeled lookups just before were made for this question.
			k = lastAsk
		}
	} else {
		k = lastAsk
	}
	if k == nil {
		k = &Ask{Question: q, Start: a.At, Calls: []Call{}}
		t.Asks = append(t.Asks, k)
	} else if k.Question == "" && q != "" {
		k.Question = q
	}
	k.End = a.At
	t.Outdated = a.Outdated
	if a.Tool == "save_answer" {
		var in struct {
			Answer string `json:"answer"`
		}
		if json.Unmarshal(a.Input, &in) == nil && in.Answer != "" && a.Error == "" {
			k.Answer = clip(in.Answer, 4000)
			return
		}
	}
	if a.Tool == scan.CaseAskTool || a.Tool == scan.CaseSaveTool {
		var in struct {
			Answer string `json:"answer"`
		}
		if json.Unmarshal(a.Input, &in) == nil && in.Answer != "" && a.Error == "" {
			k.Answer = clip(in.Answer, 4000)
		}
	}
	k.Calls = append(k.Calls, Call{ID: a.ID, At: a.At, Tool: a.Tool, Summary: a.Summary, Error: a.Error, Review: a.Review})
}

// shortKey turns an internal key into a stable, opaque id for the page.
func shortKey(k string) string {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(k); i++ {
		h ^= uint64(k[i])
		h *= 1099511628211
	}
	const hexd = "0123456789abcdef"
	b := make([]byte, 16)
	for i := range b {
		b[i] = hexd[h>>(60-4*uint(i))&0xf]
	}
	return string(b)
}
