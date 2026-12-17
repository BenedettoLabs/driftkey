package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAction(t *testing.T) {
	c := Action("x", `echo "$1" "$2"`, []string{"a b", "$(id)"}, true)
	got := c.String()
	want := `'sh' '-c' 'echo "$1" "$2"' 'sh' 'a b' '$(id)'`
	if strings.ReplaceAll(got, "'", "") != strings.ReplaceAll(want, "'", "") {
		t.Errorf("rendered as %s", got)
	}
	if !c.needsRoot || c.ID() != "x" {
		t.Errorf("%+v", c)
	}
}

// Nothing in Driftkey itself may build an Action: only programs that embed it.
func TestActionIsOnlyForEmbedders(t *testing.T) {
	root := filepath.Join("..", "..")
	allowed := map[string]bool{
		filepath.Join(root, "internal", "transport", "transport.go"):   true,
		filepath.Join(root, "internal", "transport", "action_test.go"): true,
		filepath.Join(root, "app", "run.go"):                           true,
	}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || allowed[p] {
			return err
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), "transport.Action(") {
			t.Errorf("%s builds an Action", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
