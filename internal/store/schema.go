package store

// migrations are applied in order; the index+1 is the schema version. Never
// edit a shipped step: add a new one.
var migrations = []string{
	// 1: initial schema
	`CREATE TABLE hosts (
		id           INTEGER PRIMARY KEY,
		target       TEXT NOT NULL UNIQUE,
		hostname     TEXT NOT NULL DEFAULT '',
		addr         TEXT NOT NULL DEFAULT '',
		user         TEXT NOT NULL DEFAULT '',
		kernel       TEXT NOT NULL DEFAULT '',
		release      TEXT NOT NULL DEFAULT '',
		first_seen   INTEGER NOT NULL,
		last_scan_at INTEGER
	);
	CREATE TABLE scans (
		id           INTEGER PRIMARY KEY,
		host_id      INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		started_at   INTEGER NOT NULL,
		duration_ms  INTEGER NOT NULL DEFAULT 0,
		mode         TEXT NOT NULL DEFAULT '' CHECK (mode IN ('deep','normal','')),
		status       TEXT NOT NULL CHECK (status IN ('ok','error')),
		error        TEXT NOT NULL DEFAULT '',
		counts_json  TEXT NOT NULL DEFAULT '{}',
		errors_json  TEXT NOT NULL DEFAULT '[]',
		summary_json TEXT NOT NULL DEFAULT '{}'
	);
	CREATE INDEX scans_host ON scans(host_id, started_at);
	CREATE INDEX scans_started ON scans(started_at);
	CREATE TABLE facts (
		scan_id    INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
		data_json  BLOB NOT NULL,
		compressed INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE findings (
		id              INTEGER PRIMARY KEY,
		scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
		check_id        TEXT NOT NULL,
		technique       TEXT NOT NULL DEFAULT '',
		severity        TEXT NOT NULL,
		title           TEXT NOT NULL DEFAULT '',
		detail          TEXT NOT NULL DEFAULT '',
		evidence_json   TEXT NOT NULL DEFAULT '{}',
		key             TEXT NOT NULL DEFAULT '',
		baseline_status TEXT NOT NULL DEFAULT 'new' CHECK (baseline_status IN ('new','baselined','suspicious')),
		item_kind       TEXT NOT NULL DEFAULT '',
		item_key        TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX findings_scan ON findings(scan_id);
	CREATE TABLE baseline_items (
		host_id         INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		kind            TEXT NOT NULL,
		key             TEXT NOT NULL,
		label           TEXT NOT NULL DEFAULT '',
		data_json       TEXT NOT NULL DEFAULT '{}',
		status          TEXT NOT NULL CHECK (status IN ('pending','accepted','suspicious')),
		first_seen_scan INTEGER NOT NULL DEFAULT 0,
		decided_at      INTEGER,
		note            TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (host_id, kind, key)
	);
	CREATE INDEX baseline_status ON baseline_items(host_id, status);`,
	// 2: AI triage reports, one per scan (the latest replaces older ones)
	`CREATE TABLE ai_reports (
		scan_id     INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
		model       TEXT NOT NULL DEFAULT '',
		created_at  INTEGER NOT NULL,
		report_json TEXT NOT NULL
	);`,
	// 3: host groups and scan schedules. Members are named by target, so a
	// host can be grouped before its first scan.
	`CREATE TABLE host_groups (
		id   INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE COLLATE NOCASE
	);
	CREATE TABLE host_group_members (
		group_id INTEGER NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
		target   TEXT NOT NULL,
		PRIMARY KEY (group_id, target)
	);
	CREATE TABLE schedules (
		id            INTEGER PRIMARY KEY,
		scope         TEXT NOT NULL CHECK (scope IN ('all','group','host')),
		group_id      INTEGER REFERENCES host_groups(id) ON DELETE CASCADE,
		target        TEXT NOT NULL DEFAULT '',
		every_minutes INTEGER NOT NULL,
		explain       INTEGER NOT NULL DEFAULT 0,
		next_run      INTEGER NOT NULL,
		last_run      INTEGER,
		last_note     TEXT NOT NULL DEFAULT ''
	);`,
	// 4: hosts the user added in Driftkey, alongside those in ssh config.
	// Only the path to a key is stored, never a key or password.
	`CREATE TABLE inventory (
		name          TEXT PRIMARY KEY,
		address       TEXT NOT NULL,
		user          TEXT NOT NULL DEFAULT '',
		port          INTEGER NOT NULL DEFAULT 22,
		identity_file TEXT NOT NULL DEFAULT '',
		jump          TEXT NOT NULL DEFAULT '',
		added_at      INTEGER NOT NULL
	);`,
	// 5: what each host is for: the AI's description, and the user's
	// correction, which wins.
	`CREATE TABLE host_profiles (
		host_id     INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
		report_json TEXT NOT NULL DEFAULT '',
		role        TEXT NOT NULL DEFAULT ''
	);`,
	// 6: the AI's story of an incident across hosts. The ID is a hash of
	// the incident's events, so a story of an earlier version is not shown.
	`CREATE TABLE incident_stories (
		id          TEXT PRIMARY KEY,
		report_json TEXT NOT NULL,
		created_at  INTEGER NOT NULL
	);`,
	// 7: follow-up investigations: the checks proposed, the ones a person
	// approved, every command run and its output, and the AI's reading.
	`CREATE TABLE investigations (
		id          TEXT PRIMARY KEY,
		scope       TEXT NOT NULL,
		report_json TEXT NOT NULL,
		updated_at  INTEGER NOT NULL
	);
	CREATE INDEX investigations_scope ON investigations(scope, updated_at);`,
	// 8: what AI assistants asked through the MCP server: who, with which
	// client, which tool, the input and what came back.
	`CREATE TABLE activity (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		at          INTEGER NOT NULL,
		who         TEXT NOT NULL DEFAULT '',
		client      TEXT NOT NULL DEFAULT '',
		tool        TEXT NOT NULL,
		input_json  TEXT NOT NULL DEFAULT '{}',
		summary     TEXT NOT NULL DEFAULT '',
		result_json TEXT NOT NULL DEFAULT 'null',
		error       TEXT NOT NULL DEFAULT ''
	);`,
	// 9: group assistant calls into asks and topics: the connection a call
	// came over, the topic title and the person's question the assistant
	// gave.
	`ALTER TABLE activity ADD COLUMN session TEXT NOT NULL DEFAULT '';
	ALTER TABLE activity ADD COLUMN thread TEXT NOT NULL DEFAULT '';
	ALTER TABLE activity ADD COLUMN question TEXT NOT NULL DEFAULT '';`,
	// 10: where a person reviews what a call left waiting ("host:<name>"
	// or "incident:<id>"), and whether the server that logged it was an
	// outdated build still running in the assistant's app.
	`ALTER TABLE activity ADD COLUMN review TEXT NOT NULL DEFAULT '';
	ALTER TABLE activity ADD COLUMN outdated INTEGER NOT NULL DEFAULT 0;`,
	// 11: choices the person makes in the dashboard.
	`CREATE TABLE settings (
		name  TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);`,
	// 12: responding to incidents: the steps ticked off, the person's notes
	// on open incidents and the record of closed ones.
	`CREATE TABLE response_done (
		step TEXT PRIMARY KEY,
		at   INTEGER NOT NULL
	);
	CREATE TABLE incident_cases (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		incident_id TEXT NOT NULL,
		status      TEXT NOT NULL CHECK (status IN ('open','resolved','false_alarm')),
		note        TEXT NOT NULL DEFAULT '',
		data_json   TEXT NOT NULL DEFAULT '{}',
		updated_at  INTEGER NOT NULL
	);
	CREATE INDEX incident_cases_id ON incident_cases(incident_id, status);`,
	// 13: what open incidents hold, so a later scan cannot drop it.
	`CREATE TABLE incident_signals (
		host_id     INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
		source      TEXT NOT NULL,
		kind        TEXT NOT NULL,
		key         TEXT NOT NULL,
		signal_json TEXT NOT NULL,
		PRIMARY KEY (host_id, source, kind, key)
	);`,
	// 14: the host limit of this edition, 25, held by the database too.
	`CREATE VIEW managed_hosts AS
		SELECT name FROM inventory
		UNION
		SELECT h.target FROM hosts h WHERE EXISTS (SELECT 1 FROM scans s WHERE s.host_id = h.id AND s.status = 'ok');
	CREATE TRIGGER host_limit_add BEFORE INSERT ON inventory
	WHEN NOT EXISTS (SELECT 1 FROM managed_hosts WHERE name = NEW.name)
		AND (SELECT COUNT(*) FROM managed_hosts) >= 25
	BEGIN SELECT RAISE(ABORT, 'host limit'); END;
	CREATE TRIGGER host_limit_scan BEFORE INSERT ON scans
	WHEN NEW.status = 'ok'
		AND NOT EXISTS (SELECT 1 FROM managed_hosts WHERE name = (SELECT target FROM hosts WHERE id = NEW.host_id))
		AND (SELECT COUNT(*) FROM managed_hosts) >= 25
	BEGIN SELECT RAISE(ABORT, 'host limit'); END;`,
	// 15: who made each decision; empty for Driftkey itself and for what
	// was decided before this step.
	`ALTER TABLE baseline_items ADD COLUMN decided_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE incident_cases ADD COLUMN by_who TEXT NOT NULL DEFAULT '';
	ALTER TABLE response_done ADD COLUMN by_who TEXT NOT NULL DEFAULT '';`,
	// 16: the package that brought an item, as JSON; empty when not known.
	`ALTER TABLE baseline_items ADD COLUMN install_json TEXT NOT NULL DEFAULT '';`,
	// 17: what an item looked like when it was last accepted, kept while a
	// change to it waits for a decision; empty otherwise.
	`ALTER TABLE baseline_items ADD COLUMN accepted_json TEXT NOT NULL DEFAULT '';`,
	// 18: how to connect to an added host: "" for SSH, "winrm" or "winrm-http".
	`ALTER TABLE inventory ADD COLUMN connect TEXT NOT NULL DEFAULT '';`,
}
