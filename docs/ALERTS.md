# Alerts

Driftkey can tell you when a **scheduled** scan finds something new, by email,
Slack, Microsoft Teams or a webhook. Scans you start yourself do not send.

The easiest way is **Settings → Notifications** in the dashboard: add a destination and press
**Send a test**. Slack, Teams and webhook addresses pasted there are kept in Driftkey's database
(readable only by you) and are not shown again. Variables named there must start with `DRIFTKEY_`.
What you save there replaces the whole `alerts` section below until you press
**Use the config file**.

Or add an `alerts` section to `~/.config/driftkey/config.yaml`. Passwords and
webhook addresses are secrets, so the file names the environment variable that
holds them.

```yaml
alerts:
  min_severity: medium          # low, medium, high or critical

  email:
    host: smtp.example.com
    port: 587
    username: driftkey@example.com
    password_env: DRIFTKEY_SMTP_PASSWORD
    from: driftkey@example.com
    to: [you@example.com]
    tls: starttls               # starttls, tls, or none (this computer only)

  slack:
    url_env: DRIFTKEY_SLACK_URL   # a Slack incoming webhook

  teams:
    url_env: DRIFTKEY_TEAMS_URL   # a Teams "when a webhook request is received" workflow

  webhook:
    url: https://example.com/hook # or url_env
    secret_env: DRIFTKEY_HOOK_KEY # optional: signs each request
    evidence: true                # optional: also send masked evidence (off by default)
```

Keep only the destinations you want. Then check them:

```bash
driftkey alerts test
```

## What is sent

Host name, severity, check ID, finding title, the package a change came with (what one
installation changed is one line in email and chat), and the AI's summary if the
schedule asks the AI. A webhook also gets each finding's ATT&CK technique, scan ID
and a stable key. With `evidence: true` it gets the finding's **evidence** too,
such as command lines, file paths and addresses. Common kinds of secrets are
masked, but not all of them, so turn it on only for a place allowed to hold
that. The setting is in the config file only, and changing the webhook's address
in the dashboard turns it off. No other collected data is sent.

A webhook receives `{"schema_version": 1, "subject": "...", "hosts": [{"host",
"findings": [{"severity", "check_id", "title", "technique", "technique_name",
"evidence", "scan_id", "finding_key", "from_package", "install_group"}], "ai_summary"}]}`. Fields with nothing to
say are left out. The new fields mean the same as in the
[event schema](AUTOMATION.md#events-schema-version-1), and `finding_key` is the
same as there, so you can deduplicate across both. With `secret_env` set, the header
`X-Driftkey-Signature: sha256=<hex>` is the HMAC-SHA256 of the body.

## Keep watching in the background

Schedules run while `driftkey ui` or `driftkey watch` is running. `watch` has
no web interface and suits a service. The service needs the environment
variables above, and `SSH_AUTH_SOCK` if your key has a passphrase.

Linux, `~/.config/systemd/user/driftkey.service`:

```ini
[Unit]
Description=Driftkey scheduled scans

[Service]
ExecStart=%h/.local/bin/driftkey watch
EnvironmentFile=%h/.config/driftkey/alerts.env
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now driftkey
```

On macOS use a LaunchAgent that runs `driftkey watch`, with the variables under
`EnvironmentVariables`. Keep any file that holds a secret readable only by you
(`chmod 600`).
