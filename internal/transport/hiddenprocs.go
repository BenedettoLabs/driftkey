package transport

// hiddenProcsScript looks for processes kept out of the /proc listing, one
// tab-separated line each:
//
//	mount   mount-point  root  fstype  source  (a mount on /proc/<number> or below it; fields as escaped in mountinfo)
//	hidden  pid  uid  cgroup-file  name        (in a cgroup, missing from the /proc listing, and /proc/<pid>/status still opens)
//
// followed by "#END". The second comparison needs root, the host's PID
// namespace (4026531836 is its fixed number in the kernel) and cgroups;
// without them it prints "#SKIP <reason>". "#CAP <what>" says a limit was hit.
//
// A process can start or exit while this runs, so a candidate is only
// reported after a second look: still in the cgroup, still missing from a
// fresh listing, still opening. No program is started per process.
const hiddenProcsScript = cfunc + `if [ -r /proc/self/mountinfo ]; then
  n=0
  while read -r id par dev root mp rest; do
    case $mp in /proc/[0-9]*) ;; *) continue;; esac
    n=$((n+1))
    if [ "$n" -gt 64 ]; then printf "#CAP mounts\n"; break; fi
    rest=${rest#* - }
    fs=${rest%% *}
    src=${rest#* }
    v=$mp; c; mp=$v
    v=$root; c; root=$v
    v=$fs; c; fs=$v
    v=${src%% *}; c
    printf "mount\t%s\t%s\t%s\t%s\n" "$mp" "$root" "$fs" "$v"
  done < /proc/self/mountinfo
else
  printf "#SKIP mountinfo\n"
fi

# s reads /proc/$1/status by its path and succeeds only for a process, not a thread.
s() {
  name=; uid=; tgid=
  while read -r k val; do
    case $k in
      Name:) name=$val;;
      Tgid:) tgid=$val;;
      Uid:) uid=${val%%[[:space:]]*};;
    esac
  done 2>/dev/null < "/proc/$1/status" || return 1
  [ "$tgid" = "$1" ]
}

prog=$(cat <<"AWK"
!cg && /^L [0-9]+$/ { listed[$2] = 1; next }
!cg && $0 == "E" { cg = 1; next }
{
  if (++lines > 200000) next
  if (!match($0, /:[0-9]+$/)) next
  p = substr($0, RSTART + 1)
  f = substr($0, 1, RSTART - 1)
  if (p + 0 == 0) next
  if (!(p in best) || length(f) > length(best[p]) || (length(f) == length(best[p]) && f < best[p])) best[p] = f
}
END {
  if (lines == 0) print "#SKIP nocgroup"
  if (lines > 200000) print "#CAP cgroup"
  for (p in best) if (!(p in listed)) {
    if (++n > 4096) { print "#CAP candidates"; break }
    printf "cand\t%s\t%s\n", p, best[p]
  }
}
AWK
)

euid=
while read -r k a b rest; do
  case $k in Uid:) euid=$b;; esac
done 2>/dev/null < /proc/self/status
if [ "$euid" != 0 ]; then
  printf "#SKIP root\n"
elif [ "$(readlink /proc/self/ns/pid 2>/dev/null)" != "pid:[4026531836]" ]; then
  printf "#SKIP pidns\n"
elif ! { command -v awk && command -v find && command -v grep; } >/dev/null 2>&1; then
  printf "#SKIP tools\n"
else
  T=$(printf "\t")
  {
    # The listing comes first and ends with "E": a cgroup folder can have any
    # name, so nothing after that may count as a listed process.
    for d in /proc/[0-9]*; do printf "L %s\n" "${d#/proc/}"; done
    printf "E\n"
    find /sys/fs/cgroup -type f -name cgroup.procs -exec grep -H "" {} + 2>/dev/null | head -n 200001
  } | awk "$prog" | {
    h=0
    while IFS=$T read -r tag p cg; do
      if [ "$tag" != cand ]; then printf "%s\n" "$tag"; continue; fi
      s "$p" || continue
      still=
      while read -r x; do
        if [ "$x" = "$p" ]; then still=1; break; fi
      done 2>/dev/null < "$cg"
      [ -n "$still" ] || continue
      set -- /proc/[0-9]*
      case " $* " in *"/$p "*) continue;; esac
      s "$p" || continue
      h=$((h+1))
      if [ "$h" -gt 64 ]; then printf "#CAP hidden\n"; break; fi
      v=$cg; c; cg=$v
      v=$name; c
      printf "hidden\t%s\t%s\t%s\t%s\n" "$p" "$uid" "$cg" "$v"
    done
  }
fi
printf "#END\n"
`

// HiddenProcesses lists mounts over /proc entries and processes that are
// missing from the /proc listing but can still be opened by number.
func HiddenProcesses() Command {
	return script("hidden-processes", hiddenProcsScript, true)
}
