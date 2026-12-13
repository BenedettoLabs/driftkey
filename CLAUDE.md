# Driftkey: notes for Claude

- Go CLI, module `github.com/BenedettoLabs/driftkey`. Packages live under `internal/`; the planned layout is collect, checks, baseline, store, ai, agent, report, license.
- Run `make check` (gofmt, vet, race tests) before committing.
- Remote commands must come from constructors in `internal/transport/transport.go`. Never add a way to run arbitrary strings on a target; every command is read-only. A fixed `sh -c <script>` is allowed as a command when it is a Go constant (`internal/transport/scripts.go`) with no runtime value interpolated; scripts strip control characters from values and frame file dumps with a per-run nonce.
- Target output is hostile: parsers skip bad input, never panic, cap sizes, and run values through `clean`.
- Parsers get unit tests against saved output in `testdata/facts/`. Checks (`internal/checks`) are pure functions of `collect.Facts` with table-driven tests on hand-built facts.
- Lab: `lab/lab.sh` drives Lima VMs on macOS (Apple Silicon). VMs use plain mode so nothing on the Mac is mounted. Attack scenarios go in `lab/scenarios/<name>/` as `plant.sh`, `cleanup.sh` (idempotent) and `expect` (check IDs that must fire); `lab/lab.sh test` runs them all.
- `internal/scan` runs one scan; the CLI (`scan`) and the web UI (`ui`) both call it. `internal/ui` serves the UI: loopback only, per-run token in the URL fragment, Host header check, strict CSP. Frontend is vanilla JS in `internal/ui/static/` (embedded, no build step); insert API data only with textContent, never innerHTML.
- License: Apache 2.0. Enterprise features will live in a separate private repo.
