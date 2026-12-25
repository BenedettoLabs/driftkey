package checks

import (
	"fmt"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestHiddenModule(t *testing.T) {
	hidden := func(where string) *collect.ModuleView {
		return &collect.ModuleView{Hidden: []collect.HiddenModule{{Name: "x", Where: where}}}
	}
	for _, c := range []struct {
		name string
		f    collect.Facts
		want Severity // empty means nothing
	}{
		{"not compared", collect.Facts{}, ""},
		{"clean", collect.Facts{ModuleView: &collect.ModuleView{}}, ""},
		{"not in the list", collect.Facts{ModuleView: hidden("sys")}, Critical},
		{"only symbols", collect.Facts{ModuleView: hidden("sym")}, Critical},
		{"not in sys", collect.Facts{ModuleView: hidden("proc")}, High},
		{"driver that is listed", collect.Facts{ModuleView: &collect.ModuleView{Taint: 1<<12 | 1<<13, Letters: "OE"}}, ""},
		{"driver that is not listed", collect.Facts{ModuleView: &collect.ModuleView{Taint: 1<<12 | 1<<13, Letters: "O"}}, Medium},
		{"and a hidden process", collect.Facts{ModuleView: &collect.ModuleView{Taint: 1 << 12}, HiddenProcs: []collect.HiddenProc{{PID: 4, Kind: "unlisted"}}}, High},
		{"warnings, errors, livepatch, staging", collect.Facts{ModuleView: &collect.ModuleView{Taint: 1<<9 | 1<<7 | 1<<15 | 1<<10}}, ""},
	} {
		got := runCheck(t, "S11", c.f)
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0].Severity != c.want || got[0].Key == "") {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}

	var many collect.ModuleView
	for i := range 200 {
		many.Hidden = append(many.Hidden, collect.HiddenModule{Name: fmt.Sprint("m", i), Where: "sys"})
	}
	if got := runCheck(t, "S11", collect.Facts{ModuleView: &many}); len(got) != maxHiddenAlone+1 || got[maxHiddenAlone].Key != "S11:many" {
		t.Errorf("%d findings", len(got))
	}
}
