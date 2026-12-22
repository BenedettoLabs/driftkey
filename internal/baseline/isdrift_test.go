package baseline

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestIsDrift(t *testing.T) {
	for _, k := range Kinds {
		if id := DriftCheckID(k); id != "" && !IsDrift(checks.Finding{CheckID: id}) {
			t.Errorf("%s of %s is not known as a change", id, k)
		}
	}
	for _, c := range checks.All() {
		if IsDrift(checks.Finding{CheckID: c.ID(), Evidence: map[string]string{"path": "/tmp/x"}}) {
			t.Errorf("%s is a detection", c.ID())
		}
	}
}
