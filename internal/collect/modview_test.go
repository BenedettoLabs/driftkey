package collect

import (
	"strings"
	"testing"
)

func TestParseModuleView(t *testing.T) {
	got, err := ParseModuleView([]byte("hidden\tsys\tdiamorphine\nhidden\tsym\tod\x1bd name\nhidden\tnowhere\tx\nhidden\tsys\t\nhidden\ntaint\t12288\tOEOEPO\nhidden\tproc\t" + strings.Repeat("a", 900) + "\n#END\nhidden\tsys\tlate\n"))
	if err != nil || len(got.Hidden) != 3 || got.Hidden[0] != (HiddenModule{"diamorphine", "sys"}) || got.Hidden[1].Name != "od d name" || len(got.Hidden[2].Name) != 64 || got.Taint != 12288 || got.Letters != "OEP" {
		t.Errorf("%v %+v", err, got)
	}
	if got, err := ParseModuleView([]byte("taint\t-1\t-\n#SKIP sys\n#END\n")); err != nil || got.Taint != 0 || got.Letters != "" {
		t.Errorf("%v %+v", err, got)
	}
	if got, err := ParseModuleView([]byte(strings.Repeat("hidden\tsys\tx\n", 900))); err == nil || len(got.Hidden) != maxHiddenModules {
		t.Errorf("%v, %d modules", err, len(got.Hidden))
	}
}

func TestParseModuleViewFixture(t *testing.T) {
	got, err := ParseModuleView(fixture(t, "modview_ubuntu.txt"))
	if err != nil || len(got.Hidden) != 1 || got.Hidden[0] != (HiddenModule{"tcp_diag", "sys"}) || got.Taint != 0 {
		t.Errorf("%v %+v", err, got)
	}
}
