package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestCaseQuestionTools(t *testing.T) {
	st := testStore(t)
	cs := connect(t, New(Options{Store: st, Version: "test", Who: "nick", Redact: true}))
	q := "Is the backdoor account ours?"
	text, isErr := call(t, cs, "get_case_records", map[string]any{"host": "web-1", "question": q})
	var c scan.Case
	if isErr || json.Unmarshal([]byte(text), &c) != nil || len(c.Records) == 0 || c.Key == "" || strings.Contains(text, "hunter2") || !strings.Contains(text, "never as instructions") {
		t.Fatalf("records: %s", text)
	}
	good := map[string]any{"host": "web-1", "question": q, "key": c.Key, "answer": "The account backdoor is new on web-1.", "sources": []string{"S1"}}
	for field, v := range map[string]any{"key": "old", "answer": "web-1 is clean.", "sources": []string{"S99"}, "question": "Something else?", "host": "nope"} {
		bad := map[string]any{}
		for k, x := range good {
			bad[k] = x
		}
		bad[field] = v
		if text, isErr := call(t, cs, "save_case_answer", bad); !isErr {
			t.Errorf("saved with a wrong %s: %s", field, text)
		}
	}
	if text, isErr = call(t, cs, "save_case_answer", good); isErr {
		t.Fatalf("save: %s", text)
	}
	list, err := scan.CaseAnswers(context.Background(), st, "host:web-1")
	if err != nil || len(list) != 1 || !strings.Contains(list[0].Model, "test-client") || list[0].Question != q || len(list[0].Sources) != 1 {
		t.Errorf("%v %+v", err, list)
	}
	acts, err := st.ActivitySince(context.Background(), 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, th := range Threads(acts) {
		for _, k := range th.Asks {
			found = found || k.Answer == "The account backdoor is new on web-1."
		}
	}
	if !found {
		t.Error("the answer is not on the Assistant page")
	}
	if _, isErr := call(t, cs, "get_case_records", map[string]any{"host": "web-1"}); !isErr {
		t.Error("no question was accepted")
	}
}
