#!/usr/bin/env bash
# Driftkey test lab: Ubuntu target VMs on the analyst's Mac via Lima.
#
#   lab/lab.sh up              create, start and provision all lab VMs
#   lab/lab.sh status          list lab VMs
#   lab/lab.sh scan <vm> ...   build driftkey and scan a lab VM (extra args go to driftkey scan)
#   lab/lab.sh ui ...          build driftkey and open the web UI with the lab VMs listed
#   lab/lab.sh ssh <vm>        open a shell on a lab VM
#   lab/lab.sh reset <vm>      destroy and rebuild one VM from scratch
#   lab/lab.sh down            stop all lab VMs (keeps disks)
#   lab/lab.sh destroy         delete all lab VMs and their pinned host keys
#
# VMs run in Lima "plain" mode: no host folders are mounted, so attack
# scenarios inside a VM cannot touch the Mac.
set -euo pipefail

VMS=(web db)
CPUS=2
MEMORY=2   # GiB
DISK=10    # GiB
TEMPLATE="template:ubuntu-lts"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIMA_HOME="${LIMA_HOME:-$HOME/.lima}"
KNOWN_HOSTS="$HOME/.local/share/driftkey/known_hosts"

die() { echo "lab: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 not found. Install it with: brew install $2"; }
name() { echo "lab-$1"; }
valid_vm() { local v; for v in "${VMS[@]}"; do [[ "$v" == "$1" ]] && return 0; done; die "unknown VM '$1' (choose: ${VMS[*]})"; }
exists() { limactl list --quiet 2>/dev/null | grep -qx "$(name "$1")"; }

forget_key() {
  local port
  port="$(limactl list --format '{{.SSHLocalPort}}' "$(name "$1")" 2>/dev/null || true)"
  if [[ -n "$port" && -f "$KNOWN_HOSTS" ]]; then
    ssh-keygen -R "[127.0.0.1]:$port" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || true
  fi
}

up_one() {
  local vm="$1" n
  n="$(name "$vm")"
  if ! exists "$vm"; then
    echo "==> Creating $n"
    limactl create --name="$n" --cpus="$CPUS" --memory="$MEMORY" --disk="$DISK" \
      --plain --tty=false "$TEMPLATE"
  fi
  echo "==> Starting $n"
  limactl start --tty=false "$n"
  if ! limactl shell "$n" test -f /var/lib/driftkey-lab/provisioned 2>/dev/null; then
    echo "==> Provisioning $n"
    limactl shell "$n" sudo bash -s < "$ROOT/lab/provision/common.sh"
    if [[ -f "$ROOT/lab/provision/$vm.sh" ]]; then
      limactl shell "$n" sudo bash -s < "$ROOT/lab/provision/$vm.sh"
    fi
    limactl shell "$n" sudo bash -c 'mkdir -p /var/lib/driftkey-lab && touch /var/lib/driftkey-lab/provisioned'
  fi
}

build() {
  need go go
  (cd "$ROOT" && go build -o bin/driftkey ./cmd/driftkey)
}

cmd="${1:-}"; shift || true
case "$cmd" in
  up)
    need limactl lima
    for vm in "${VMS[@]}"; do up_one "$vm"; done
    echo
    echo "Lab is up. Try: lab/lab.sh scan web"
    ;;
  status)
    need limactl lima
    limactl list | { head -1; grep -E '^lab-' || true; }
    ;;
  scan)
    need limactl lima
    vm="${1:-}"; [[ -n "$vm" ]] || die "usage: lab.sh scan <vm> [driftkey flags]"; shift
    valid_vm "$vm"
    build
    "$ROOT/bin/driftkey" scan --ssh-config "$LIMA_HOME/$(name "$vm")/ssh.config" "lima-$(name "$vm")" "$@"
    ;;
  ui)
    need limactl lima
    build
    "$ROOT/bin/driftkey" ui --ssh-config "$LIMA_HOME/lab-*/ssh.config" "$@"
    ;;
  ssh)
    need limactl lima
    vm="${1:-}"; [[ -n "$vm" ]] || die "usage: lab.sh ssh <vm>"; valid_vm "$vm"
    limactl shell "$(name "$vm")"
    ;;
  reset)
    need limactl lima
    vm="${1:-}"; [[ -n "$vm" ]] || die "usage: lab.sh reset <vm>"; valid_vm "$vm"
    forget_key "$vm"
    limactl delete --force "$(name "$vm")" || true
    up_one "$vm"
    ;;
  down)
    need limactl lima
    for vm in "${VMS[@]}"; do exists "$vm" && limactl stop "$(name "$vm")"; done
    ;;
  destroy)
    need limactl lima
    for vm in "${VMS[@]}"; do
      if exists "$vm"; then forget_key "$vm"; limactl delete --force "$(name "$vm")"; fi
    done
    ;;
  attack|test)
    die "'$cmd' arrives in milestone 2 (attack scenarios)"
    ;;
  *)
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
    [[ -z "$cmd" ]] || exit 1
    ;;
esac
