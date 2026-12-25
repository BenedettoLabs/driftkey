#!/usr/bin/env bash
# Attack: a tool is dropped into /usr/sbin under a name that looks like part
# of the system. Runs as root inside the VM. Expect: S9.
set -euo pipefail

printf '#!/bin/sh\necho lab\n' > /usr/sbin/systemd-netlogd
chmod 755 /usr/sbin/systemd-netlogd
