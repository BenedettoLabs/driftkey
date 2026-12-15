// Package license holds what this edition of Driftkey allows.
package license

// Edition names this build.
const Edition = "Community (open source)"

// MaxHosts is how many hosts this edition manages. It is a constant, so no
// flag, setting or build option changes it. The database enforces the same
// number on its own (see the host limit step in internal/store/schema.go).
const MaxHosts = 25
