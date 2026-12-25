package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// notes explain the events whose title has the given words.
var notes = []struct{ words, meaning string }{
	{"Someone logged in as deploy", "This is most likely how they got in: one address guessed passwords until deploy's worked."},
	{"reverse shell", "This is not nginx. The program is bash, and its input and output are a network connection to 203.0.113.9, the address that guessed the password."},
	{"mounted over /proc", "An empty folder covers this process's entry, which is why ps does not show it."},
	{"svc-backup", "A new account that can log in, named like a backup job."},
	{"log in as deploy", "Whoever holds this key can come back as deploy, also after the password is changed."},
	{"cron.service", "cron's own file is untouched, so a quick look at it would find nothing. The extra file next to it starts the attacker's program."},
}

// tell saves an AI assistant's account of the incident. It was written by
// Claude for this recording; the demo asks no AI model.
func tell(ctx context.Context, st *store.Store, now time.Time) error {
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil {
		return err
	}
	if len(incs) != 1 {
		return fmt.Errorf("%d incidents, want 1", len(incs))
	}
	inc := incs[0]
	story := agent.Story{
		IncidentID: inc.ID, Confidence: "high", Model: "Claude (recorded for this demo)", CreatedAt: now.UTC(), Unrelated: []int{},
		Summary: "Someone guessed the password of deploy on web-01, took control of the server and moved on to db-01. On web-01 a bash shell calls itself nginx " +
			"and is connected to the attacker's address. On both servers a running process is hidden from ps, and the trusted cron service was changed to start /usr/local/lib/.netd-sync.",
		EntryPoint: "Most likely the login as deploy on web-01 from 203.0.113.9, after many wrong passwords from that address.",
		Spread:     "The same SSH key, the same new account svc-backup and the same change to cron are on both servers. How they reached db-01 is not shown.",
		NextSteps: []string{"What the hidden process on each server is: its number is in the alert.", "Where else the SSH key ci@build-04 is accepted.",
			"Which other servers 203.0.113.9 logged in to."},
		Response: []string{"Isolate web-01 and db-01 from the network, but leave them running.", "Save evidence before you remove anything.",
			"Rebuild both from clean images, and replace every password and key they held."},
		ClosingNote: "Guessed password on web-01, then a hidden process and ways back in on web-01 and db-01. Both isolated and rebuilt.",
	}
	for i, e := range inc.Events {
		for _, n := range notes {
			if strings.Contains(e.Title, n.words) {
				story.Steps = append(story.Steps, agent.StoryStep{Event: i, Meaning: n.meaning})
				break
			}
		}
	}
	data, err := json.Marshal(story)
	if err != nil {
		return err
	}
	return st.SaveIncidentStory(ctx, inc.ID, data)
}
