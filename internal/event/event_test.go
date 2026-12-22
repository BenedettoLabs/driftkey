package event

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

func TestHostileEvidence(t *testing.T) {
	in := map[string]string{
		"cmdline":  "a\nb\r\x00\x1b[2J\u0085\u2028\u202e\x7f\t\xff end",
		"long":     strings.Repeat("é", 5000),
		"password": "mysql -pHunter2 --token abc123secret",
		"empty":    "",
		"bad\nkey": "v",
	}
	out := Evidence(in)
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(data), "\n\r") {
		t.Errorf("not one line: %s", data)
	}
	for k, v := range out {
		if strings.ContainsFunc(k+v, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u202e' }) {
			t.Errorf("%q = %q keeps control characters", k, v)
		}
		if len(v) > MaxValue+len("…") {
			t.Errorf("%q is %d bytes", k, len(v))
		}
	}
	if strings.Contains(string(data), "Hunter2") || strings.Contains(string(data), "abc123secret") {
		t.Errorf("secret kept: %s", data)
	}
	if _, ok := out["empty"]; ok {
		t.Error("empty value kept")
	}
}

func TestEvidenceTotalIsBounded(t *testing.T) {
	in := map[string]string{}
	for i := range 100 {
		in["k"+strconv.Itoa(i)] = strings.Repeat("x", 900)
	}
	size := 0
	for k, v := range Evidence(in) {
		size += len(k) + len(v)
	}
	if size == 0 || size > MaxEvidence {
		t.Errorf("size = %d", size)
	}
}

// A cut must not come before masking, or a key cut short would slip through.
func TestTextMasksBeforeCutting(t *testing.T) {
	s := strings.Repeat("x ", 40) + "AKIAABCDEFGHIJKLMNOP"
	if got := Text(s, 90); strings.Contains(got, "AKIA") {
		t.Errorf("got %q", got)
	}
}

func TestKey(t *testing.T) {
	a := Key("web", "P1", "P1:/tmp/x", "title one")
	if len(a) != 32 || a != Key("web", "P1", "P1:/tmp/x", "title two") {
		t.Errorf("the title changed the key: %s", a)
	}
	for _, other := range []string{Key("db", "P1", "P1:/tmp/x", ""), Key("web", "P2", "P1:/tmp/x", ""), Key("web", "P1", "P1:/tmp/y", "")} {
		if other == a {
			t.Error("two findings share a key")
		}
	}
	if Key("web", "P1", "", "a") == Key("web", "P1", "", "b") {
		t.Error("findings without a key are not told apart by title")
	}
}

// Every technique the checks and drift rules report has a name.
func TestEveryTechniqueIsNamed(t *testing.T) {
	id := regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	files, _ := filepath.Glob("../checks/*.go")
	more, _ := filepath.Glob("../baseline/*.go")
	n := 0
	for _, path := range append(files, more...) {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && id.MatchString(s) {
					n++
					if TechniqueName(s) == "" {
						t.Errorf("%s: %s has no name", path, s)
					}
				}
			}
			return true
		})
	}
	if n < 15 {
		t.Errorf("only found %d technique IDs", n)
	}
}
