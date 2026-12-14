package mcpserver

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestThreads(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	id := int64(0)
	act := func(min int, session, thread, question, tool string) store.Activity {
		id++
		a := store.Activity{ID: id, At: t0.Add(time.Duration(min) * time.Minute), Who: "nick", Client: "app", Session: session,
			Thread: thread, Question: question, Tool: tool, Summary: tool + " result", Input: json.RawMessage(`{}`)}
		if tool == "save_answer" {
			a.Input = json.RawMessage(`{"answer":"web-2 listens on 4444."}`)
		}
		return a
	}
	acts := []store.Activity{
		// Chat 1: an unlabeled first call, then labeled calls, an answer and a follow-up.
		act(0, "s1", "", "", "fleet_overview"),
		act(1, "s1", "Port 4444", "Who listens on 4444?", "search_fleet"),
		act(1, "s1", "Port 4444", "Who listens on 4444?", "get_host"),
		act(2, "s1", "Port 4444", "Who listens on 4444?", "save_answer"),
		// Chat 2 on the same connection, interleaved.
		act(3, "s1", "New accounts", "Any new accounts?", "search_fleet"),
		act(4, "s1", "port 4444", "Is it still open on web-2?", "get_host"),
		// Another connection, unlabeled, then again after a long gap.
		act(5, "s2", "", "", "list_incidents"),
		act(6, "s2", "", "", "get_incident"),
		act(90, "s2", "", "", "fleet_overview"),
	}
	th := Threads(acts)
	var got []string
	for _, x := range th {
		var asks []string
		for _, k := range x.Asks {
			asks = append(asks, fmt.Sprintf("%q:%d:%v", k.Question, len(k.Calls), k.Answer != ""))
		}
		got = append(got, x.Title+" ["+strings.Join(asks, " ")+"]")
	}
	if len(th) != 4 {
		t.Fatalf("%d threads:\n%s", len(th), strings.Join(got, "\n"))
	}
	if got[2] != `port 4444 ["Who listens on 4444?":3:true "Is it still open on web-2?":1:false]` {
		t.Errorf("labeled topic:\n%s", strings.Join(got, "\n"))
	}
	// Newest first: the second chat on s2, the first, then the two topics.
	if got[3] != `New accounts ["Any new accounts?":1:false]` || got[1] != ` ["":2:false]` || got[0] != ` ["":1:false]` {
		t.Errorf("topics:\n%s", strings.Join(got, "\n"))
	}
	if th[2].Asks[0].Answer != "web-2 listens on 4444." || th[0].Key == th[1].Key || th[0].Key == "" {
		t.Errorf("answer or keys: %+v", th)
	}
	// Stable keys across calls, for the page to keep a topic open.
	if again := Threads(acts); again[2].Key != th[2].Key {
		t.Error("keys changed")
	}
}

func TestThreadsUnlabeledGap(t *testing.T) {
	t0 := time.Now()
	acts := []store.Activity{
		{ID: 1, At: t0, Client: "app", Question: "Is it connected?", Tool: "search_fleet"},
		{ID: 2, At: t0.Add(13 * time.Minute), Client: "app", Tool: "search_fleet"},
	}
	if th := Threads(acts); len(th) != 2 {
		t.Errorf("an unlabeled call 13 minutes later joined the old topic: %d topics", len(th))
	}
}

func TestThreadsOldRecords(t *testing.T) {
	at := time.Now()
	th := Threads([]store.Activity{{ID: 1, At: at, Session: "s", Tool: "search_fleet", Input: json.RawMessage(`{"question":"Who listens on 4444?","thread":"Ports"}`)}})
	if len(th) != 1 || th[0].Title != "Ports" || th[0].Asks[0].Question != "Who listens on 4444?" {
		t.Errorf("%+v", th[0])
	}
}
