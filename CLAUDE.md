# Driftkey: notes for Claude

- Go CLI, module `github.com/BenedettoLabs/driftkey`. Packages live under `internal/`; the planned layout is collect, checks, baseline, store, ai, agent, report, license.
- Run `make check` (gofmt, vet, race tests) before committing.
- Remote commands must come from constructors in `internal/transport/transport.go`. Never add a way to run arbitrary strings on a target; every command is read-only. A fixed `sh -c <script>` is allowed as a command when it is a Go constant (`internal/transport/scripts.go`) with no runtime value interpolated; scripts strip control characters from values and frame file dumps with a per-run nonce.
- Follow-up checks (`internal/transport/followup.go`) are catalog entries whose argument is validated and passed as `$1` to a constant script. Proposals (AI or rules) are accepted only with arguments seen on that host (`scan.allowedArgs`, extended by `learn` from earlier results), and nothing runs without an explicit approval call.
- "Ask your fleet" (`internal/fleet`) runs a validated structured `Query` over the store in Go, never SQL from a model. `scan.Ask` undoes model slips that would hide results (unasked review filters, negations in "without" searches).
- `internal/mcpserver` (`driftkey mcp`) exposes read-only tools over MCP (official Go SDK), stdio or loopback HTTP with a bearer token. Every call is logged to `activity` (migration 8) with `who`; tools never run commands on hosts or change records.
- Target output is hostile: parsers skip bad input, never panic, cap sizes, and run values through `clean`.
- Parsers get unit tests against saved output in `testdata/facts/`. Checks (`internal/checks`) are pure functions of `collect.Facts` with table-driven tests on hand-built facts.
- Lab: `lab/lab.sh` drives Lima VMs on macOS (Apple Silicon). VMs use plain mode so nothing on the Mac is mounted. Attack scenarios go in `lab/scenarios/<name>/` as `plant.sh`, `cleanup.sh` (idempotent) and `expect` (check IDs that must fire); `lab/lab.sh test` runs them all.
- `internal/scan` runs one scan; the CLI (`scan`) and the web UI (`ui`) both call it. `internal/ui` serves the UI: loopback only, per-run token in the URL fragment, Host header check, strict CSP. Frontend is vanilla JS in `internal/ui/static/` (embedded, no build step); insert API data only with textContent, never innerHTML.
- License: Apache 2.0. Enterprise features will live in a separate private repo.
- `internal/store` is the only SQLite user (modernc.org/sqlite, no cgo). Schema changes are new steps appended to `migrations` in `schema.go`; never edit a shipped step. Multi-statement changes use one transaction (`ApplyScan`, `Decide`, `AcceptAll`) so the CLI and the UI server can share the file.
- `internal/baseline` derives baseline items from `collect.Facts` (pure) and builds the drift findings N1, S1, S2, S3, A1, X1. They are pure functions of items, not part of `checks.All`. `scan.Process` is the one place that diffs, decides deep or normal mode, and saves; tests call it with hand-built facts.
- Item keys must be stable (no pids) and bounded: hash long values with `part`.
