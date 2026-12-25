package export

import (
	"encoding/json"
	"strings"
	"testing"
)

// The arguments of a command line repeat it in pieces, where a secret may not
// be recognized any more.
func TestArgumentsAreMasked(t *testing.T) {
	for _, line := range []string{
		`{"cmdline":"backup --password hunter2secret a b","args":["backup","--password","hunter2secret","a b"]}`,
		`{"cmdline":"mysqldump -phunter2secret my db","args":["mysqldump","-phunter2secret","my db"]}`,
		`{"cmdline":"curl -H Authorization: Bearer hunter2secret x","args":["curl","-H","Authorization: Bearer hunter2secret","x"]}`,
	} {
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(mask(v))
		if strings.Contains(string(b), "hunter2secret") {
			t.Errorf("%s", b)
		}
	}
	var v any
	json.Unmarshal([]byte(`{"cmdline":"python3 /srv/a b.py","args":["python3","/srv/a b.py"]}`), &v)
	if b, _ := json.Marshal(mask(v)); !strings.Contains(string(b), `"/srv/a b.py"]`) {
		t.Errorf("harmless arguments were lost: %s", b)
	}
}
