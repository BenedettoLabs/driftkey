#!/usr/bin/env bash
# Driftkey test lab: Ubuntu target VMs on the analyst's Mac via Lima.
#
#   lab/lab.sh up              create, start and provision all lab VMs
#   lab/lab.sh status          list lab VMs
#   lab/lab.sh scan <vm> ...   build driftkey and scan a lab VM (extra args go to driftkey scan)
#   lab/lab.sh scenarios       list attack scenarios (lab/scenarios/<name>/)
#   lab/lab.sh attack <scenario> [vm]    plant an attack in a VM (default vm: web)
#   lab/lab.sh cleanup <scenario> [vm]   remove a planted attack
#   lab/lab.sh test [vm]       scan the clean VM (a deep first scan into a temporary
#                              store), accept it as the baseline, then plant, scan and
#                              clean up every scenario; PASS/FAIL per scenario,
#                              non-zero exit on any FAIL
#   lab/lab.sh record <vm> <folder>
#                              like test, but plant every attack next to ordinary
#                              changes (lab/ordinary) and keep each scan in a
#                              folder, for lab/score to test an AI model with
#   lab/lab.sh ui ...          build driftkey and open the web UI with the lab VMs listed
#   lab/lab.sh distro <template> ...
#                              for each Lima template (e.g. debian-11, alpine):
#                              create a throwaway VM, run the test suite on it
#                              and delete it
#   lab/lab.sh ssh <vm>        open a shell on a lab VM
#   lab/lab.sh test local      (GitHub's test machines only) run the suite against
#                              this machine, reached as LAB_TARGET in LAB_SSH_CONFIG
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
# Distro test VMs are named dk-*, so the web UI's lab-* glob does not list them.
name() { case $1 in dk-*) echo "$1" ;; *) echo "lab-$1" ;; esac; }
# "local" plants attacks on the machine running this script, so it is only
# allowed on a CI runner, which is thrown away afterwards.
local_ok() { [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]; }
valid_vm() { local v; [[ "$1" == local ]] && { local_ok || die "'local' is only for GitHub's test machines"; return 0; }; [[ "$1" == dk-* ]] && return 0; for v in "${VMS[@]}"; do [[ "$v" == "$1" ]] && return 0; done; die "unknown VM '$1' (choose: ${VMS[*]})"; }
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
    limactl shell "$n" sudo sh -s < "$ROOT/lab/provision/common.sh"
    if [[ -f "$ROOT/lab/provision/$vm.sh" ]]; then
      limactl shell "$n" sudo bash -s < "$ROOT/lab/provision/$vm.sh"
    fi
    limactl shell "$n" sudo bash -c 'mkdir -p /var/lib/driftkey-lab && touch /var/lib/driftkey-lab/provisioned'
  fi
}

build() {
  need go go
  make -C "$ROOT" -s build
}

# driftkey_target <vm>: the ssh target name of a lab VM.
driftkey_target() { if [[ "$1" == local ]]; then echo "$LAB_TARGET"; else echo "lima-$(name "$1")"; fi; }

# driftkey_scan <vm> [driftkey scan flags]: scan a lab VM with the built binary.
driftkey_scan() {
  local vm="$1"; shift
  local rc=0 config="$LIMA_HOME/$(name "$vm")/ssh.config"
  [[ "$vm" != local ]] || config="$LAB_SSH_CONFIG"
  HOME="${DK_HOME:-$HOME}" "$ROOT/bin/driftkey" scan ${LAB_NO_AI:+--no-ai} --accept-new-host-keys --ssh-config "$config" "$(driftkey_target "$vm")" "$@" || rc=$?
  # Exit status 2 means the scan worked and reported findings.
  [[ $rc -eq 0 || $rc -eq 2 ]]
}

# own_home <folder>: from now on driftkey uses this folder as its home, so that a
# test never writes to the analyst's own files, such as the pinned host keys.
# The analyst's settings are copied, for tests with an AI model.
own_home() {
  DK_HOME="$1/home"
  mkdir -p "$DK_HOME/.config/driftkey"
  if [[ -f "$HOME/.config/driftkey/config.yaml" ]]; then cp "$HOME/.config/driftkey/config.yaml" "$DK_HOME/.config/driftkey/"; fi
}

SCENARIOS="$ROOT/lab/scenarios"

scenario_names() {
  local d
  for d in "$SCENARIOS"/*/; do [[ -f "${d}plant.sh" ]] && basename "$d"; done
  return 0
}

valid_scenario() {
  [[ -n "$1" && "$1" != */* && -f "$SCENARIOS/$1/plant.sh" && -f "$SCENARIOS/$1/cleanup.sh" ]] \
    || die "unknown scenario '$1' (choose: $(scenario_names | tr '\n' ' '))"
}

# run_script <vm> <file>: run a script as root inside a VM.
run_script() {
  if [[ "$1" == local ]]; then
    local_ok || die "refusing to plant on this machine"
    sudo bash -s < "$2"
  else
    limactl shell "$(name "$1")" sudo bash -s < "$2"
  fi
}

plant()   { run_script "$1" "$SCENARIOS/$2/plant.sh"; }
cleanup() { run_script "$1" "$SCENARIOS/$2/cleanup.sh"; }

# has_check <json> <check id>: does the scan output hold a finding from that check?
has_check() {
  if command -v jq >/dev/null 2>&1; then
    jq -e --arg id "$2" '[.findings[].check_id] | index($id) != null' <<<"$1" >/dev/null
  else
    grep -Eq "\"check_id\": *\"$2\"" <<<"$1"
  fi
}

# cannot_plant <vm> <scenario>: prints what the VM lacks for it, if anything.
cannot_plant() {
  local run=(limactl shell "$(name "$1")" sudo)
  [[ "$1" != local ]] || run=(sudo)
  # A scenario with a "needs-systemd" file cannot be planted without systemd.
  if [[ -e "$SCENARIOS/$2/needs-systemd" ]] && ! "${run[@]}" test -d /run/systemd/system; then echo systemd; return; fi
  if [[ -e "$SCENARIOS/$2/needs-kubernetes" ]] && ! "${run[@]}" sh -c 'test -s /etc/rancher/k3s/k3s.yaml || test -s /etc/kubernetes/admin.conf'; then echo Kubernetes; fi
}

# finding_ids <json>: the distinct check IDs in the scan output, space separated.
finding_ids() {
  if command -v jq >/dev/null 2>&1; then
    jq -r '[.findings[].check_id] | unique | join(" ")' <<<"$1"
  else
    grep -Eo "\"check_id\": *\"[A-Za-z0-9]+\"" <<<"$1" | sed -E 's/.*: *"//; s/"$//' | sort -u | tr '\n' ' '
  fi
}

test_scenario() {
  local vm="$1" sc="$2" json missing="" id lacks
  lacks="$(cannot_plant "$vm" "$sc" < /dev/null)"
  if [[ -n "$lacks" ]]; then
    echo "SKIP  $sc (needs $lacks, which $vm does not have)"; skipped=$((skipped + 1)); return 0
  fi
  plant "$vm" "$sc" || { echo "FAIL  $sc (plant failed)"; cleanup "$vm" "$sc" || true; return 1; }
  sleep 2
  if ! json="$(driftkey_scan "$vm" --format json)"; then
    echo "FAIL  $sc (scan failed)"; cleanup "$vm" "$sc" || true; return 1
  fi
  cleanup "$vm" "$sc" || echo "warning: cleanup of $sc failed" >&2
  while IFS= read -r id; do
    [[ -z "$id" ]] && continue
    has_check "$json" "$id" || missing+="$id "
  done < "$SCENARIOS/$sc/expect"
  if [[ -z "$missing" ]]; then
    echo "PASS  $sc (found: $(finding_ids "$json"))"
  else
    echo "FAIL  $sc (missing: ${missing% }; found: $(finding_ids "$json"))"
    return 1
  fi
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
    driftkey_scan "$vm" "$@"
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
  distro)
    need limactl lima
    [[ $# -gt 0 ]] || die "usage: lab.sh distro <template> ..."
    result=0
    for t in "$@"; do
      [[ "$t" =~ ^[a-z0-9.-]+$ ]] || die "bad template name '$t'"
      vm="dk-${t//./-}"
      echo "=================== $t"
      if ! { limactl create --name="$vm" --cpus="$CPUS" --memory="$MEMORY" --disk="$DISK" \
               --plain --tty=false "template:$t" >/dev/null 2>&1 && limactl start --tty=false "$vm" >/dev/null 2>&1; }; then
        echo "FAIL  $t (VM did not start)"; result=1
      else
        forget_key "$vm"
        limactl shell "$vm" sh -c '. /etc/os-release; echo "INFO  $PRETTY_NAME, $(uname -m), kernel $(uname -r)"'
        if limactl shell "$vm" sudo sh -s < "$ROOT/lab/provision/common.sh"; then
          LAB_NO_AI=1 "$0" test "$vm" || result=1
        else
          echo "FAIL  $t (setup failed)"; result=1
        fi
        forget_key "$vm"
      fi
      limactl delete --force "$vm" >/dev/null 2>&1 || true
    done
    exit "$result"
    ;;
  scenarios)
    scenario_names
    ;;
  attack)
    need limactl lima
    sc="${1:-}"; [[ -n "$sc" ]] || die "usage: lab.sh attack <scenario> [vm]"; valid_scenario "$sc"
    vm="${2:-web}"; valid_vm "$vm"
    plant "$vm" "$sc"
    echo "Planted '$sc' in $vm. Scan it with: lab/lab.sh scan $vm   Remove it with: lab/lab.sh cleanup $sc $vm"
    ;;
  cleanup)
    need limactl lima
    sc="${1:-}"; [[ -n "$sc" ]] || die "usage: lab.sh cleanup <scenario> [vm]"; valid_scenario "$sc"
    vm="${2:-web}"; valid_vm "$vm"
    cleanup "$vm" "$sc"
    echo "Cleaned up '$sc' in $vm."
    ;;
  test)
    vm="${1:-web}"; valid_vm "$vm"
    [[ "$vm" == local ]] || need limactl lima
    build
    # Use a throwaway store so the lab never touches (or depends on) the
    # analyst's real baselines.
    store_dir="$(mktemp -d)"
    trap 'rm -rf "$store_dir"' EXIT
    export DRIFTKEY_STORE="$store_dir/lab.db"
    own_home "$store_dir"
    # Start from a known state: remove leftovers from an interrupted run.
    for sc in $(scenario_names); do cleanup "$vm" "$sc" >/dev/null 2>&1 || true; done

    echo "==> Scanning clean $vm (deep first scan)"
    clean_json="$(driftkey_scan "$vm" --format json)" || die "scan of clean $vm failed"
    if command -v jq >/dev/null 2>&1; then
      jq -r '"INFO  first scan: \(.findings | length) finding(s), errors: \(.errors)"' <<<"$clean_json"
      jq -r '.findings[] | "      \(.check_id) \(.title)"' <<<"$clean_json"
    fi
    clean_p="$(finding_ids "$clean_json" | tr ' ' '\n' | grep -E '^P' | tr '\n' ' ' || true)"
    if [[ -n "$clean_p" ]]; then
      echo "WARN  clean $vm has P findings (false positives): $clean_p" >&2
      if command -v jq >/dev/null 2>&1; then
        jq -r '.findings[] | select(.check_id | startswith("P")) | "      \(.check_id) \(.title)"' <<<"$clean_json" >&2
      fi
    else
      echo "OK    clean $vm has no P findings"
    fi
    echo "==> Accepting the clean $vm as its baseline"
    HOME="$DK_HOME" "$ROOT/bin/driftkey" baseline accept "$(driftkey_target "$vm")" || die "baseline accept failed"

    failed=0 skipped=0
    for sc in $(scenario_names); do
      echo "==> Scenario $sc"
      test_scenario "$vm" "$sc" || failed=$((failed + 1))
    done
    echo
    if (( failed > 0 )); then echo "$failed scenario(s) FAILED"; exit 1; fi
    if (( skipped > 0 )); then echo "All scenarios passed, except $skipped skipped"; else echo "All scenarios passed"; fi
    ;;
  record)
    vm="${1:-}"; out="${2:-}"
    [[ -n "$vm" && -n "$out" ]] || die "usage: lab.sh record <vm> <folder>"
    [[ "$vm" != local ]] || die "record needs a lab VM"
    valid_vm "$vm"; need limactl lima; build
    mkdir -p "$out"
    [[ -z "$(ls -A "$out")" ]] || die "$out is not empty"
    export LAB_NO_AI=1
    base="$(mktemp -d)"
    own_home "$base"
    ordinary() { run_script "$vm" "$ROOT/lab/ordinary/$1.sh"; }
    trap 'rm -rf "$base"; ordinary cleanup >/dev/null 2>&1 || true' EXIT
    for sc in $(scenario_names); do cleanup "$vm" "$sc" >/dev/null 2>&1 || true; done
    ordinary cleanup
    echo "==> Scanning clean $vm"
    DRIFTKEY_STORE="$base/base.db" driftkey_scan "$vm" --format json >/dev/null || die "scan of clean $vm failed"
    HOME="$DK_HOME" DRIFTKEY_STORE="$base/base.db" "$ROOT/bin/driftkey" baseline accept "$(driftkey_target "$vm")" || die "baseline accept failed"
    ordinary plant || die "could not make the ordinary changes"
    # guessed-login stays in the SSH log, so it comes last.
    for sc in ordinary $(scenario_names | grep -vx guessed-login) guessed-login; do
      if [[ -n "$(cannot_plant "$vm" "$sc" < /dev/null)" ]]; then echo "SKIP  $sc"; continue; fi
      cp "$base/base.db" "$out/$sc.db"
      if [[ "$sc" != ordinary ]]; then plant "$vm" "$sc" >/dev/null || die "could not plant $sc"; fi
      sleep 2
      rc=0; DRIFTKEY_STORE="$out/$sc.db" driftkey_scan "$vm" --format json >/dev/null || rc=1
      if [[ "$sc" != ordinary ]]; then cleanup "$vm" "$sc" >/dev/null || true; fi
      [[ $rc -eq 0 ]] || die "scan of $sc failed"
      echo "OK    $sc"
    done
    echo "Now run: go run ./lab/score -cases $out"
    ;;
  *)
    sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'
    [[ -z "$cmd" ]] || exit 1
    ;;
esac
