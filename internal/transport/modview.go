package transport

// moduleViewScript compares the places where the kernel names its loaded
// modules, one tab-separated line for each module that one of them leaves out:
//
//	hidden  where  name
//
// where is sys for one that /sys/module calls live and /proc/modules does not
// list, proc for the reverse, and sym for one that only has symbols in
// /proc/kallsyms. Then comes "taint <number> <letters>": the kernel's taint
// flags, and the taint letters of all listed modules, or "-".
//
// Modules come and go, so a difference counts only when it is there again a
// second later. "#SKIP modules" says that the kernel has no list of modules,
// "#SKIP sys" that /sys has none to compare with, and "#END" comes last.
const moduleViewScript = cfunc + `LC_ALL=C; export LC_ALL
if ! [ -r /proc/modules ] || ! command -v awk >/dev/null 2>&1; then printf "#SKIP modules\n#END\n"; exit 0; fi
prog=$(cat <<"AWK"
$0 == "names" { part = 2; next }
$0 == "symbols" { part = 3; next }
$0 == "after" { part = 4; next }
!part { proc[$1] = 1; if ($5 == "Live") live[$1] = 1; next }
part == 2 { sys[$1] = 1; if ($2 == "live") { up[$1] = 1; n++ } next }
part == 4 { proc[$1] = 1; if ($5 == "Live") still[$1] = 1; next }
# Programs and probes that the kernel makes itself have names in brackets too.
NF == 4 && $4 ~ /^\[.*\]$/ { m = substr($4, 2, length($4) - 2); if (m != "bpf" && m !~ /^__builtin__/) sym[m] = 1 }
END {
  if (!n) { print "#SKIP sys"; exit }
  for (m in up) if (!(m in proc)) print "hidden sys " m
  for (m in live) if ((m in still) && !(m in sys)) print "hidden proc " m
  for (m in sym) if (!(m in proc) && !(m in sys)) print "hidden sym " m
}
AWK
)
look() {
  {
    cat /proc/modules
    printf "names\n"
    # Only modules that were loaded have this file, not what is built in.
    for f in /sys/module/*/initstate; do
      x=; IFS= read -r x 2>/dev/null < "$f" || continue
      v=${f%/initstate}; v=${v##*/}; c; printf "%s %s\n" "$v" "$x"
    done
    printf "symbols\n"
    cat /proc/kallsyms 2>/dev/null
    # The symbols take a while to read. What was loaded meanwhile is listed now.
    printf "after\n"
    cat /proc/modules
  } | awk "$prog"
}
A=$(look)
case $A in *hidden*)
  sleep 1
  A=$({ printf "%s\nagain\n" "$A"; look; } | awk "\$0 == \"again\" { a = 1; next } !a { was[\$0] = 1; next } \$0 in was");;
esac
printf "%s\n" "$A" | head -n 200 | while read -r k w v; do
  case $k in "#SKIP") printf "#SKIP sys\n";; hidden) c; printf "hidden\t%s\t%s\n" "$w" "$v";; esac
done
t=; read -r t 2>/dev/null < /proc/sys/kernel/tainted
l=$(awk "NF > 6 { gsub(/[^A-Z]/, \"\", \$7); s = s \$7 } END { print s }" /proc/modules | cut -c1-2000)
if [ -n "$t" ]; then printf "taint\t%s\t%s\n" "$t" "${l:--}"; fi
printf "#END\n"
`

// ModuleView compares the kernel's lists of loaded modules.
func ModuleView() Command { return script("module-view", moduleViewScript, true) }
