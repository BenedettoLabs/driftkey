#!/usr/bin/env bash
# Attack: four ways to stay on a machine. A cron entry, a systemd service
# (the file only: it is never started), an SSH key for user "deploy", and a
# new local account. Runs as root inside the VM. Expect: S1 S2 S3 A1.
set -euo pipefail

# Cron: a job in /etc/cron.d.
cat > /etc/cron.d/driftkey-test <<'CRON'
* * * * * root /bin/true # driftkey lab persistence test
CRON
chmod 644 /etc/cron.d/driftkey-test

# systemd: a service file, loaded but not started.
cat > /etc/systemd/system/driftkey-test.service <<'UNIT'
[Unit]
Description=Driftkey lab persistence test (never started)

[Service]
ExecStart=/bin/true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload

# SSH: an authorized key for user deploy (the lab provisions this user).
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
# A freshly generated throwaway key whose private half was discarded.
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIbRPqAIBFQryAhKTzxe1in0KLLwH5KzaWBMLdLC31AO driftkey-lab-test' >> /home/deploy/.ssh/authorized_keys
chown deploy:deploy /home/deploy/.ssh/authorized_keys
chmod 600 /home/deploy/.ssh/authorized_keys

# Account: a new service-looking user.
id svc-backup >/dev/null 2>&1 || useradd --system --create-home --shell /bin/bash svc-backup
