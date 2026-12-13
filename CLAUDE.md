# Driftkey: notes for Claude

- Go CLI, module `github.com/BenedettoLabs/driftkey`. Packages live under `internal/`; the planned layout is collect, checks, baseline, store, ai, agent, report, license.
- Run `make check` (gofmt, vet, race tests) before committing.
- Remote commands must come from constructors in `internal/transport/transport.go`. Never add a way to run arbitrary strings on a target; every command is read-only.
- `internal/scan` runs one scan; the CLI (`scan`) and the web UI (`ui`) both call it. `internal/ui` serves the UI: loopback only, per-run token in the URL fragment, Host header check, strict CSP. Frontend is vanilla JS in `internal/ui/static/` (embedded, no build step); insert API data only with textContent, never innerHTML.
- Parsers get unit tests against saved output in `testdata/facts/`.
- Lab: `lab/lab.sh` drives Lima VMs on macOS (Apple Silicon). VMs use plain mode so nothing on the Mac is mounted. Attack scenarios go in `lab/scenarios/<name>/` (milestone 2).
- License: Apache 2.0. Enterprise features will live in a separate private repo.
