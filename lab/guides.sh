#!/usr/bin/env bash
# Do the response guides work? For each case: plant a harmless stand-in in a
# lab VM, scan, take the guide Driftkey writes for the finding, run its
# commands in order as an ordinary user with sudo, and check that the stand-in
# is gone, the real service still runs, evidence was kept, nothing else on the
# host changed and a rescan no longer reports it.
#
#   lab/guides.sh [-v] <vm> [case ...]   (a VM of lab.sh, or dk-*; -v shows
#                                         each command and its output)
#
# Needs jq, and a VM set up with lab/provision/common.sh. Name the cases for a
# host without systemd or with other services; init-script is for OpenRC only,
# and the kube-* and pod-* cases need k3s.
set -euo pipefail
verbose=; [[ "${1:-}" != -v ]] || { verbose=1; shift; }
vm="${1:?usage: lab/guides.sh [-v] <vm> [case ...]}"; shift
[[ "$vm" == dk-* ]] || vm="lab-$vm"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSHCONF="${LIMA_HOME:-$HOME/.lima}/$vm/ssh.config"
tmp="$(mktemp -d)"; trap 'rm -rf "${tmp:?}"' EXIT
# Keep out of the analyst's own settings, store and pinned host keys.
# The search for changed and stray programs is slow, so it runs only when wanted.
packages=false; [[ $# -gt 0 && " $* " != *-program\ * ]] || packages=true
printf 'scan:\n  package_check: '"$packages"'\nssh:\n  known_hosts: %s/known_hosts\nstore:\n  path: %s/lab.db\n' "$tmp" "$tmp" > "$tmp/config.yaml"
driftkey() { env -u DRIFTKEY_STORE "$ROOT/bin/driftkey" --config "$tmp/config.yaml" "$@"; }

node=; # the name of a Kubernetes node, asked below

# case | check | text in the evidence | steps a person would leave out, because
# their text says they are for another situation
CASES='
dropin|S2|10-limits.conf|
every-service|S2|service.d/x.conf|
timer|S2|dk-up.timer|If a packaged unit has
service|S2|dk-up.service|If a packaged unit has
socket|S2|dk-in.socket|If a packaged unit has
template|S2|dk-in@.service|If a packaged unit has
masked|S2|etc/systemd/system/rsyslog.service|
masked-runtime|S2|run/systemd/system/rsyslog.service|
log-off|L2|rsyslog|
global-unit|S2|dk-w.service|If a packaged unit has|if a packaged unit has
odd-name|S2|*.service|
unknown-exe|X1|/opt/dk/run|
alias|S2|dk-cron.service|
packaged-unit|S2|systemd/system/cron|Only if no package|If you moved the file
user-unit|S2|dk-u.service|If a packaged unit has
user-unit-out|S2|dk-u.service|If a packaged unit has
generator|S2|dk-g|
init-script|S2|dk-svc|Only if a package owns
cron-line|S1|dk-job|
crontab|S1|dk-bad|
cron-script|S1|cron.hourly/dk|Only if a package owns
cron-script-packaged|S1|cron.daily/logrotate|Only if no package
account|A1|dkbo|
account-uid0|A1|dktoor|
ssh-key|S3|deploy|
ssh-key-swapped|S3|deploy|
profile|S4|/home/deploy/.bashrc|
sudoers|A2|dk-deploy|
preload|S5|.bashrc|
suid|A3|.dk/helper|
suid-swapped|A3|.dk/passwd|
hidden-mount|P9|dk-empty|
reverse-shell|P5|127.0.0.2|
listener|N1|8099|
hidden-script|P2|dk-s.sh|
module|S6||
no-history|L2|.bash_history|
deleted-binary|P1||
webshell|P3||
fake-kthread|P4||
renamed-shell|P5|4445|
debugger|P6||
preload-env|P7||
preload-env|P8||
udev-rule|S7|driftkey-test|Remove the lines
pam-exec|S7|driftkey-test|Remove the lines
sshd-dropin|S7|driftkey-test|Remove the lines
changed-program|S8|scp|
stray-program|S9|netlogd|
wiped-login|L3||
guessed-login|L1|dk-guess|
locked-files|S10|/etc/cron.d/driftkey-locked|
locked-swapped|S10|/tmp/.dk/passwd|
hidden-module|S11||
injected-code|P11||
packet-socket|P10||
spaced-script|P2|dk a.sh|
put-back|S7||
kube-escape|K1||
kube-escape|K2|driftkey-lab|
kube-manifest|K3|driftkey-lab|
kube-open-config|K5||
kube-cni|K6||
pod-script|P2|dk a.sh|
pod-link|P2|/tmp/dk/|
pod-sniff|P10||
'
on_vm() { ssh -n -F "$SSHCONF" "lima-$vm" "$@"; }
root() { ssh -F "$SSHCONF" "lima-$vm" "sudo bash -s -- $*" < "$ROOT/lab/guides/vm.sh"; }
# plant and clean: a stand-in of lab/guides/vm.sh, or an attack of lab/scenarios
plant() { if [[ -d "$ROOT/lab/scenarios/$1" && "$1" != reverse-shell && "$1" != hidden-script && "$1" != preload && "$1" != suid && "$1" != sudoers ]]; then ssh -F "$SSHCONF" "lima-$vm" sudo bash -s < "$ROOT/lab/scenarios/$1/plant.sh"; else root plant "$1"; fi; }
clean() { if [[ -f "$ROOT/lab/scenarios/$1/cleanup.sh" ]]; then ssh -F "$SSHCONF" "lima-$vm" sudo bash -s < "$ROOT/lab/scenarios/$1/cleanup.sh"; fi; root clean "$1"; }
scan() {
  local rc=0
  driftkey scan --no-ai --accept-new-host-keys --ssh-config "$SSHCONF" "lima-$vm" --format json < /dev/null || rc=$?
  [[ $rc -eq 0 || $rc -eq 2 ]]
}
# pick <scan> <check> <text>: the key of the finding
pick() { jq -r --arg c "$2" --arg m "$3" '[.findings[] | select(.check_id == $c and (.evidence | [.[]] | join("\n") | contains($m)))][0].key // empty' "$1"; }
# now <scan> <key>: what a finding says about the host as it is
now() { jq -c --arg k "$2" '.findings[] | select(.key == $k) | .evidence | with_entries(select(.key | startswith("previous") | not))' "$1"; }
say() { [[ -z "$verbose" ]] || echo "  $*"; }

make -C "$ROOT" -s build
(cd "$ROOT" && go build -o "$tmp/guides" ./lab/guides)
root setup
node="$(on_vm uname -n | tr '[:upper:]' '[:lower:]')"
scan > "$tmp/clean.json" || { echo "scan failed" >&2; exit 1; }
driftkey baseline accept "lima-$vm" >/dev/null
cron="$(on_vm 'if rpm -q cronie >/dev/null 2>&1; then echo cronie; else echo cron; fi')" # the package of the cron service
failed=0

run_case() { # <case> <check> <text> <steps to leave out, as a pattern>
  local decide name=$1 check=$2 text=$3 skip=$4 key n i cmd words pids out rc wrong=""
  root snapshot > "$tmp/before"
  plant "$name" >/dev/null; sleep 1
  if [[ "$name" == put-back ]]; then scan > /dev/null; root swap "$name" >/dev/null; fi
  scan > "$tmp/scan.json" || { echo "FAIL  $name (scan failed)"; return 1; }
  key="$(pick "$tmp/scan.json" "$check" "$text")"
  [[ -n "$key" ]] || { echo "FAIL  $name (no $check finding)"; return 1; }
  "$tmp/guides" "$key" < "$tmp/scan.json" > "$tmp/steps.json" || { echo "FAIL  $name (no guide)"; return 1; }
  [[ "$name" != *-swapped ]] || root swap "$name" >/dev/null
  n="$(jq length "$tmp/steps.json")"
  for ((i = 0; i < n; i++)); do
    words="$(jq -r ".[$i].text" "$tmp/steps.json")"; cmd="$(jq -r ".[$i].command // empty" "$tmp/steps.json")"
    [[ -n "$cmd" ]] || continue
    if [[ -n "$skip" ]] && grep -Eq "$skip" <<<"$words"; then say "- left out: $words"; continue; fi
    if [[ "$cmd" == *PID* ]]; then
      pids="$(root pid "$name" | tr '\n' ' ' | sed 's/ *$//')"
      [[ -n "$pids" ]] || { say "- no process left for: $cmd"; continue; }
      if [[ "$cmd" == "sudo kill -9 PID" ]]; then cmd="sudo kill -9 $pids"; else cmd="${cmd//PID/${pids%% *}}"; fi
    fi
    cmd="${cmd//ADDRESS/127.0.0.2}"
    cmd="${cmd//NODE/$node}"; cmd="${cmd//POD/driftkey-lab-escape}"; [[ "$name" != kube-cni ]] || cmd="${cmd//FILE/driftkey-lab}"
    case $name in packaged-unit) cmd="${cmd//PACKAGE/$cron}" ;; *) cmd="${cmd//PACKAGE/logrotate}" ;; esac
    cmd="${cmd//dnf reinstall/dnf -y reinstall}" # nobody is there to say yes
    rc=0; out="$(on_vm "export EDITOR=/usr/local/bin/dk-edit; [ ! -f ~/.dk-kube ] || export KUBECONFIG=~/.dk-kube; $cmd" 2>&1)" || rc=$?
    say "\$ $cmd"; [[ -z "$verbose" ]] || { sed 's/^/      /' <<<"$out" | head -n 12; echo "      (exit $rc)"; }
    if LC_ALL=C grep -q $'\033' <<<"$out"; then wrong+="a terminal code got through: $cmd"$'\n'; fi
    if [[ $rc -ne 0 && "$cmd" != dpkg* && "$name" != *-swapped ]] && ! grep -Eq 'is normal|cannot connect|is mounted' <<<"$words" && [[ "$out" != *"iptables: command not found"* && "$out" != *"No such process"* ]]; then wrong+="exit $rc: $cmd: ${out:0:200}"$'\n'; fi
  done
  wrong+="$(root check "$name")"
  root snapshot > "$tmp/after"
  out="$(diff "$tmp/before" "$tmp/after" | grep '^[<>]' || true)"
  scan > "$tmp/again.json" || wrong+=$'\n'"rescan failed"
  # A file that was put back is reported once more, as changed, but not as it was.
  if [[ "$name" == put-back && "$(jq -r --arg k "$key" '.findings[] | select(.key == $k) | .title' "$tmp/scan.json")" != "Changed, and now back"* ]]; then wrong+=$'\n'"not reported as put back"; fi
  # These guides end with a decision, not with a removal.
  case "$name $check" in *-swapped\ *|stray-program\ *|put-back\ *|unknown-exe\ *|wiped-login\ *|guessed-login\ *|kube-escape\ K2) decide=1 ;; *) decide= ;; esac
  if [[ -z "$decide" && "$(now "$tmp/scan.json" "$key")" == "$(now "$tmp/again.json" "$key")" ]]; then wrong+=$'\n'"the rescan still reports it"; fi
  rc=0
  if [[ -z "${wrong//[$'\n ']/}" ]]; then echo "PASS  $name ($check)"; else rc=1; echo "FAIL  $name ($check)"; sed '/^$/d; s/^/      /' <<<"$wrong"; fi
  [[ -z "$out" ]] || sed 's/^/      left changed: /' <<<"$out"
  return $rc
}

while IFS='|' read -r name check text skip <&3; do
  [[ -n "$name" ]] || continue
  if [[ $# -eq 0 && ( "$name" == init-script || "$name" == *-program || "$name" == kube-* || "$name" == pod-* ) ]]; then echo "SKIP  $name (runs only when named)"; continue; fi
  if [[ $# -gt 0 && " $* " != *" $name "* ]]; then continue; fi
  run_case "$name" "$check" "$text" "$skip" || failed=$((failed + 1))
  clean "$name" >/dev/null || true
done 3<<<"$CASES"
root unset
[[ $failed -eq 0 ]] || { echo "$failed case(s) FAILED"; exit 1; }
echo "All guides passed"
