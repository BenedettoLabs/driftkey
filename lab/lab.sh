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
#   lab/lab.sh first <vm>      plant each attack before Driftkey ever saw the host, and
#                              list what the first scan reports about it
#   lab/lab.sh record <vm> <folder>
#                              like test, but plant every attack next to ordinary
#                              changes (lab/ordinary) and keep each scan in a
#                              folder, for lab/score to test an AI model with
#   lab/lab.sh ways <vm>       plant every attack at once and check that a scan over
#                              SSH, one on the VM itself (as a user and as root)
#                              and an imported file from the collection script agree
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
# Set LAB_CONFIG to a Driftkey config file to scan with those settings and known
# hosts instead of your own. test, record and ways use temporary ones anyway.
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
  "$ROOT/bin/driftkey" scan ${LAB_CONFIG:+--config "$LAB_CONFIG"} ${LAB_NO_AI:+--no-ai} --accept-new-host-keys --ssh-config "$config" "$(driftkey_target "$vm")" "$@" || rc=$?
  # Exit status 2 means the scan worked and reported findings.
  [[ $rc -eq 0 || $rc -eq 2 ]]
}

# own_config <folder>: from now on driftkey uses settings in this folder, so that
# a test never writes to your own files, such as the pinned host keys. Your other
# settings are copied, for tests with an AI model. A LAB_CONFIG you set stays.
own_config() {
  local mine="$HOME/.config/driftkey/config.yaml"
  [[ -z "${LAB_CONFIG:-}" ]] || return 0
  export LAB_CONFIG="$1/config.yaml"
  (umask 077; : > "$LAB_CONFIG")
  if [[ -z "${LAB_NO_AI:-}" && -f "$mine" ]]; then
    awk '/^[^ \t#]/ { ssh = /^ssh[ \t]*:/ } !ssh' "$mine" >> "$LAB_CONFIG"
  fi
  printf '\nssh:\n  known_hosts: %s\n' "$1/known_hosts" >> "$LAB_CONFIG"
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

# only_new <json>: the scan output without the findings the clean host had, in
# clean_json. A busy host has some of its own, and one of those must not pass
# for the attack. Logins (L1) keep one title, so their evidence is compared too.
only_new() {
  if [[ -z "${clean_json:-}" ]] || ! command -v jq >/dev/null 2>&1; then printf '%s' "$1"; return; fi
  jq -n --slurpfile now <(printf '%s' "$1") --slurpfile was <(printf '%s' "$clean_json") '
    def k: [.check_id, .title, (if .check_id == "L1" then .evidence else null end)];
    ($was[0].findings | map(k)) as $old | {findings: [$now[0].findings[] | select(k as $k | $old | index([$k]) | not)]}'
}

# cannot_plant <vm> <scenario>: prints what the VM lacks for it, if anything.
cannot_plant() {
  local run=(limactl shell "$(name "$1")" sudo)
  [[ "$1" != local ]] || run=(sudo)
  # A scenario with a "needs-systemd" file cannot be planted without systemd.
  if [[ -e "$SCENARIOS/$2/needs-systemd" ]] && ! "${run[@]}" test -d /run/systemd/system; then echo systemd; return; fi
  if [[ -e "$SCENARIOS/$2/needs-kubernetes" ]] && ! "${run[@]}" sh -c 'test -s /etc/rancher/k3s/k3s.yaml || test -s /etc/kubernetes/admin.conf'; then echo Kubernetes; return; fi
  # A "needs" file has what else it takes on its first line, and a test for it on the second.
  if [[ -e "$SCENARIOS/$2/needs" ]] && ! "${run[@]}" sh -c "$(sed -n 2p "$SCENARIOS/$2/needs")" >/dev/null 2>&1; then sed -n 1p "$SCENARIOS/$2/needs"; fi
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
  json="$(only_new "$json")"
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
    own_config "$store_dir"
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
    "$ROOT/bin/driftkey" baseline accept --config "$LAB_CONFIG" "$(driftkey_target "$vm")" || die "baseline accept failed"
    # What is still reported after that is not from an attack either, and can
    # have another title now that it is no longer the first scan.
    again="$(driftkey_scan "$vm" --format json)" || die "second scan of clean $vm failed"
    if command -v jq >/dev/null 2>&1; then
      clean_json="$(jq -n --slurpfile a <(printf '%s' "$clean_json") --slurpfile b <(printf '%s' "$again") '{findings: ($a[0].findings + $b[0].findings)}')"
    fi

    # LAB_PART=1/2 runs every second scenario, to share the work between machines.
    failed=0 skipped=0 nr=0 part="${LAB_PART:-1/1}"
    [[ "$part" =~ ^[1-9]/[1-9]$ ]] || die "LAB_PART must look like 1/2"
    for sc in $(scenario_names); do
      nr=$((nr + 1)); (( nr % ${part#*/} == ${part%/*} % ${part#*/} )) || continue
      echo "==> Scenario $sc"
      test_scenario "$vm" "$sc" || failed=$((failed + 1))
    done
    echo
    if (( failed > 0 )); then echo "$failed scenario(s) FAILED"; exit 1; fi
    if (( skipped > 0 )); then echo "All scenarios passed, except $skipped skipped"; else echo "All scenarios passed"; fi
    ;;
  first)
    vm="${1:-}"; [[ -n "$vm" && "$vm" != local ]] || die "usage: lab.sh first <vm>"
    valid_vm "$vm"; need limactl lima; need jq jq; build
    export LAB_NO_AI=1
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    own_config "$work"
    for sc in $(scenario_names); do cleanup "$vm" "$sc" >/dev/null 2>&1 || true; done
    # Every scan gets a new database, so that each one is a first scan.
    first_scan() { DRIFTKEY_STORE="$work/$1.db" driftkey_scan "$vm" --format json | jq -c '[.findings[] | {id: .check_id, severity, title}] | sort'; }
    clean="$(first_scan clean)" || die "scan of clean $vm failed"
    echo "INFO  clean: $(jq -r 'map("\(.id) \(.severity): \(.title)") | join("; ")' <<<"$clean")"
    total=0 serious=0 low=0
    for sc in $(scenario_names); do
      lacks="$(cannot_plant "$vm" "$sc" < /dev/null)"
      if [[ -n "$lacks" ]]; then echo "SKIP  $sc (needs $lacks)"; continue; fi
      total=$((total + 1))
      if ! plant "$vm" "$sc" >/dev/null; then echo "FAIL  $sc (plant failed)"; cleanup "$vm" "$sc" >/dev/null || true; continue; fi
      sleep 2
      found="$(first_scan "$sc")" || found='[]'
      cleanup "$vm" "$sc" >/dev/null 2>&1 || echo "warning: cleanup of $sc failed" >&2
      new="$(jq -r --argjson clean "$clean" '. - $clean | map("\(.id) \(.severity)") | unique | join(", ")' <<<"$found")"
      case "$new" in
        *critical*|*high*) serious=$((serious + 1)); echo "HIGH  $sc: $new" ;;
        ?*) low=$((low + 1)); echo "LOW   $sc: $new" ;;
        *) echo "NONE  $sc: no alert, only an item to review at most" ;;
      esac
    done
    echo "Of $total attacks, the first scan reported $serious as high or critical and $low as medium or low."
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
    own_config "$base"
    ordinary() { run_script "$vm" "$ROOT/lab/ordinary/$1.sh"; }
    trap 'rm -rf "$base"; ordinary cleanup >/dev/null 2>&1 || true' EXIT
    for sc in $(scenario_names); do cleanup "$vm" "$sc" >/dev/null 2>&1 || true; done
    ordinary cleanup
    echo "==> Scanning clean $vm"
    DRIFTKEY_STORE="$base/base.db" driftkey_scan "$vm" --format json >/dev/null || die "scan of clean $vm failed"
    DRIFTKEY_STORE="$base/base.db" "$ROOT/bin/driftkey" baseline accept --config "$LAB_CONFIG" "$(driftkey_target "$vm")" || die "baseline accept failed"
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
  ways)
    vm="${1:-}"; [[ -n "$vm" && "$vm" != local ]] || die "usage: lab.sh ways <vm>"
    valid_vm "$vm"; need limactl lima; build
    export LAB_NO_AI=1
    n="$(name "$vm")" dk="$ROOT/bin/driftkey" work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    own_config "$work"
    in_vm() { limactl shell --workdir / "$n" "$@"; }
    case "$(in_vm uname -m)" in aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
    (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/driftkey" ./cmd/driftkey)
    # Where install.sh puts it. The rest goes in memory-backed folders, gone
    # when the VM stops.
    in_vm sh -c 'mkdir -p ~/.local/bin && cat > ~/.local/bin/.new && chmod 755 ~/.local/bin/.new && mv ~/.local/bin/.new ~/.local/bin/driftkey' < "$work/driftkey"
    prog="$(in_vm sh -c 'echo ~/.local/bin/driftkey')"
    mine="$(in_vm mktemp -d /dev/shm/driftkey-lab.XXXXXX)"
    roots="$(in_vm sudo mktemp -d /run/driftkey-lab.XXXXXX)"
    "$dk" collect-script | in_vm sudo tee "$roots/collect.sh" >/dev/null

    found_ok() { local rc=0; "$@" >/dev/null || rc=$?; [[ $rc -eq 0 || $rc -eq 2 ]]; }
    look() {
      # These start and stop by themselves, and would differ by time only.
      in_vm sudo sh -c 'systemctl stop fwupd-refresh.timer packagekit fwupd' >/dev/null 2>&1 || true
      DRIFTKEY_STORE="$work/ssh.db" driftkey_scan "$vm" >/dev/null || die "scan over SSH failed"
      found_ok in_vm "$prog" scan --local --no-ai --store "$mine/dk.db" || die "scan on the VM as a user failed"
      found_ok in_vm sudo "$prog" scan --local --no-ai --store "$roots/dk.db" || die "scan on the VM as root failed"
      local file
      file="$(in_vm sudo sh -c 'cd "$1" && exec sh collect.sh 2>collect.log' sh "$roots")" || die "the collection script failed"
      in_vm sudo cat "$file" > "$work/collected"
      found_ok "$dk" import --config "$LAB_CONFIG" --no-ai --name lab --store "$work/file.db" "$work/collected" || die "import failed"
    }
    compare() {
      in_vm cat "$mine/dk.db" > "$work/user.db"
      in_vm sudo cat "$roots/dk.db" > "$work/root.db"
      (cd "$ROOT" && go run ./lab/ways "ssh=$work/ssh.db" "local-user=$work/user.db" "local-root=$work/root.db" "file=$work/file.db")
    }
    for sc in $(scenario_names); do cleanup "$vm" "$sc" >/dev/null 2>&1 || true; done
    result=0
    echo "==> Clean $vm"
    look; compare || result=1
    DRIFTKEY_STORE="$work/ssh.db" "$dk" baseline accept --config "$LAB_CONFIG" "$(driftkey_target "$vm")" >/dev/null
    in_vm "$prog" baseline accept this-computer --store "$mine/dk.db" >/dev/null
    in_vm sudo "$prog" baseline accept this-computer --store "$roots/dk.db" >/dev/null
    "$dk" baseline accept --config "$LAB_CONFIG" file:lab --store "$work/file.db" >/dev/null
    echo "==> Every attack planted"
    for sc in $(scenario_names); do
      if [[ -n "$(cannot_plant "$vm" "$sc" < /dev/null)" ]]; then continue; fi
      plant "$vm" "$sc" >/dev/null || { echo "FAIL  could not plant $sc"; result=1; }
    done
    sleep 2
    look; compare || result=1
    for sc in $(scenario_names); do cleanup "$vm" "$sc" >/dev/null 2>&1 || echo "warning: cleanup of $sc failed" >&2; done
    if (( result == 0 )); then echo "PASS  every way of looking agrees on $vm"; else echo "FAIL  the ways differ on $vm"; fi
    exit "$result"
    ;;
  *)
    sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
    [[ -z "$cmd" ]] || exit 1
    ;;
esac
