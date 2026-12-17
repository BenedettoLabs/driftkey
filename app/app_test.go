package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func open(t *testing.T) *Dashboard {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	d, err := Open(context.Background(), Options{
		StorePath: filepath.Join(dir, "d.db"),
		Hosts:     []string{"dk.example.com"},
		Authenticate: func(r *http.Request) (Person, bool) {
			switch r.Header.Get("Who") {
			case "viewer":
				return Person{Name: "viewer", Level: LevelRead}, true
			case "admin":
				return Person{Name: "admin", Level: LevelAdmin}, true
			}
			return Person{}, false
		},
		ModelNeedsRespond: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestDashboard(t *testing.T) {
	d := open(t)
	for _, c := range []struct {
		name, method, url, who, body string
		want                         int
	}{
		{"signed out", "GET", "https://dk.example.com/api/info", "", "", 401},
		{"viewer reads", "GET", "https://DK.example.com/api/info", "viewer", "", 200},
		{"viewer cannot administer", "GET", "https://dk.example.com/api/settings", "viewer", "", 403},
		{"admin can", "GET", "https://dk.example.com/api/settings", "admin", "", 200},
		{"other host name", "GET", "https://evil.example.com/api/info", "admin", "", 403},
		{"loopback name", "GET", "http://127.0.0.1:0/api/info", "admin", "", 403},
		{"viewer asks the model", "POST", "https://dk.example.com/api/ask", "viewer", `{"question":"any new keys?"}`, 403},
	} {
		r := httptest.NewRequest(c.method, c.url, strings.NewReader(c.body))
		r.Header.Set("Who", c.who)
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, r)
		if w.Code != c.want {
			body, _ := io.ReadAll(w.Body)
			t.Errorf("%s: got %d %s, want %d", c.name, w.Code, body, c.want)
		}
	}
}

// A person who may only read gets no tool that posts or proposes.
func TestAssistantTools(t *testing.T) {
	d := open(t)
	for _, c := range []struct {
		level Level
		posts bool
	}{{LevelRead, false}, {LevelRespond, true}} {
		ts := httptest.NewServer(d.Assistant(Person{Name: "p", Level: c.level}))
		ctx := context.Background()
		sess, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
			Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL}, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := sess.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		posts := false
		for _, tool := range res.Tools {
			if tool.Name == "propose_checks" || tool.Name == "save_triage" || tool.Name == "save_incident_story" {
				posts = true
			}
		}
		if posts != c.posts {
			t.Errorf("level %d: posting tools %v, want %v", c.level, posts, c.posts)
		}
		sess.Close()
		ts.Close()
	}
}
