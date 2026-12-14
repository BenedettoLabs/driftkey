package ui

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/config"
)

// Close must be safe to call, and twice.
func TestServerClose(t *testing.T) {
	s, err := New(Options{Config: config.Default()})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s.Close()
}
