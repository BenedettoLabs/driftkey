package transport

// kubernetesScript reads what a Kubernetes node keeps about itself on its own
// disk. It asks no server and uses no credentials. A host that has none of the
// folders of a node ends after a few tests. One tab-separated line each:
//
//	box       id  type  namespace  pod  container  image  sandbox  flags
//	mount     id  ro|rw  source  target          a folder of the host in that container
//	manifest  path  sha256  size  owner:mode     a pod the node starts by itself
//	line      text                               what stands out in the manifest above
//	plugins   folder  count  sha256              network plugins or their settings
//	line      name sha256                        one of them
//	setting   path  name  value                  how the kubelet lets callers in
//	open      path  owner  mode                  credentials any account can read
//
// followed by "#END". "#CAP <what>" says a limit was hit. type is "container"
// or "sandbox"; flags are "privileged", "sysadmin", "hostpid", "hostnet",
// "hostipc", separated by commas, the host ones on the sandbox only.
//
// The runtime's state files and the manifests can hold passwords, so they are
// taken apart here and only the fields above leave the host.
const kubernetesScript = cfunc + `H=
k=
for d in /var/lib/kubelet /var/lib/rancher /etc/kubernetes /var/snap/microk8s /var/lib/k0s; do
  if [ -d "$H$d" ]; then k=1; break; fi
done
if [ -z "$k" ]; then echo "#END"; exit 0; fi
LC_ALL=C; export LC_ALL

# The state files are JSON. Cut at every quote, each piece is either inside or
# outside a string, so no text in a string can pass for structure.
J=$(cat <<"AWK"
function cl(s) { gsub(/[\001-\037\177]/, " ", s); return s }
function put(s, p) {
  p = path[d]
  if (p == "/annotations") an[key] = s
  else if (p == "/process/capabilities/bounding") cap[s] = 1
  else if (p == "/linux/maskedPaths") masked = 1
  else if (p == "/linux/namespaces[]") { if (key == "type") ns[s] = 1 }
  else if (p == "/mounts[]") { if (key == "source") src = s; else if (key == "destination") dst = s }
  else if (p == "/mounts[]/options") { if (s == "ro") ro = 1 }
}
function out(  t, f, i, q) {
  q = "io.kubernetes.cri."
  t = an[q "container-type"]
  if (t == "") t = an["io.kubernetes.cri-o.ContainerType"]
  if (t != "container" && t != "sandbox") return
  f = ""
  if (("CAP_SYS_ADMIN" in cap) && !masked) f = "privileged"
  else if ("CAP_SYS_ADMIN" in cap) f = "sysadmin"
  if (t == "sandbox") {
    if (!("pid" in ns)) f = f ",hostpid"
    if (!("network" in ns)) f = f ",hostnet"
    if (!("ipc" in ns)) f = f ",hostipc"
  }
  sub(/^,/, "", f)
  printf "box\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", id, t, \
    cl(first(an[q "sandbox-namespace"], first(an["io.kubernetes.pod.namespace"], an["io.kubernetes.cri-o.Namespace"]))), \
    cl(first(an[q "sandbox-name"], first(an["io.kubernetes.pod.name"], an["io.kubernetes.cri-o.KubeName"]))), \
    cl(first(an[q "container-name"], an["io.kubernetes.container.name"])), \
    cl(first(an[q "image-name"], an["io.kubernetes.cri-o.ImageName"])), \
    cl(first(an[q "sandbox-id"], an["io.kubernetes.cri-o.SandboxID"])), f
  for (i = 1; i <= mounts && i <= 64; i++) printf "mount\t%s\t%s\n", id, cl2(mount[i])
  if (mounts > 64) print "#CAP mounts"
}
function first(a, b) { return a != "" ? a : b }
function cl2(s,  a, n) { n = split(s, a, "\t"); return a[1] "\t" cl(a[2]) "\t" cl(a[3]) }
function read(file,  s, more, str, n, i, ch, bs) {
  split("", an); split("", cap); split("", ns); split("", mount); split("", path); split("", type)
  d = 0; path[0] = ""; type[0] = ""; key = ""; masked = 0; mounts = 0; inside = 0; str = ""; iskey = 0
  while ((getline s < file) > 0) {
    if (inside) {
      str = str s
      bs = 0
      for (i = length(s); i > 0 && substr(s, i, 1) == "\\"; i--) bs++
      if (bs % 2) { str = str "\""; continue }
      if (iskey) key = str; else put(str)
      iskey = 0; inside = 0
      continue
    }
    n = length(s)
    for (i = 1; i <= n; i++) {
      ch = substr(s, i, 1)
      if (ch == "{" || ch == "[") {
        if (type[d] == "[") p = path[d] "[]"; else p = (d ? path[d] "/" key : "")
        if (++d > 64) { close(file); return 0 }
        path[d] = p; type[d] = ch; iskey = (ch == "{")
        if (p == "/mounts[]") { src = ""; dst = ""; ro = 0 }
      } else if (ch == "}" || ch == "]") {
        if (ch == "}" && path[d] == "/mounts[]" && src ~ /^\// && src !~ own) mount[++mounts] = (ro ? "ro" : "rw") "\t" src "\t" dst
        if (d > 0) d--
        iskey = 0
      } else if (ch == ",") iskey = (type[d] == "{")
    }
    inside = 1; str = ""
  }
  close(file)
  return 1
}
BEGIN {
  RS = "\""
  # What the kubelet and the runtime give every container themselves.
  own = "/pods/[0-9a-f-]+/(etc-hosts$|containers/|volumes/|volume-subpaths/)|/sandboxes/[0-9a-f]+/|/overlay-containers/[0-9a-f]+/"
  for (a = 1; a < ARGC; a++) {
    m = split(ARGV[a], part, "/")
    id = part[m - 1]
    if (id == "userdata") id = part[m - 2]
    if (id ~ /^[0-9a-f]+$/ && length(id) == 64 && read(ARGV[a])) out()
  }
}
AWK
)
set --
for r in /run/containerd /run/k3s/containerd /var/snap/microk8s/common/run/containerd /run/k0s/containerd; do
  for f in "$H$r"/io.containerd.runtime.v2.task/k8s.io/*/config.json; do if [ -f "$f" ]; then set -- "$@" "$f"; fi; done
done
for f in "$H"/run/containers/storage/overlay-containers/*/userdata/config.json; do if [ -f "$f" ]; then set -- "$@" "$f"; fi; done
if [ "$#" -gt 1500 ]; then echo "#CAP containers"; fi
if [ "$#" -gt 0 ] && [ "$#" -le 1500 ]; then awk "$J" "$@"; fi

# What a manifest says about power over the node. Everything else in it, such
# as the settings of the program, stays here.
Y=$(cat <<"AWK"
{ gsub(/[\001-\037\177"]/, " "); sub(/^[ -]+/, ""); sub(/[ \t]+$/, ""); if ($0 == "" || $0 ~ /^#/) next; hp-- }
/^hostPath *:/ { hp = 3; next }
/^(image|privileged|hostPID|hostNetwork|hostIPC) *: *[^ ]/ || (hp > 0 && /^path *: *[^ ]/) {
  k = $0; sub(/ *:.*/, "", k); v = $0; sub(/^[^:]*: */, "", v); sub(/ #.*/, "", v); gsub(/ /, "", v)
  if (k == "path") k = "hostPath"
  l = k ": " substr(v, 1, 200)
  if (!(l in seen) && ++n <= 40) { seen[l] = 1; print "line\t" l }
}
AWK
)
# A name with a new line cannot be read below, so that is said.
N=$(printf "\nx"); N=${N%x}
n=0
for d in /etc/kubernetes/manifests /var/lib/rancher/k3s/agent/pod-manifests /var/lib/rancher/rke2/agent/pod-manifests \
  /var/lib/rancher/k3s/server/manifests /var/lib/rancher/rke2/server/manifests /var/lib/k0s/manifests; do
  if [ -d "$H$d" ]; then find "$H$d/" -maxdepth 2 ! -type d ! -name ".*" \( -path "*$N*" -exec echo "#CAP manifests" \; -o -print \) 2>/dev/null; fi
done | sort -u | while IFS= read -r f; do
  if [ "$f" = "#CAP manifests" ]; then echo "$f"; continue; fi
  if ! [ -f "$f" ]; then continue; fi
  case ${f#"$H"} in */server/manifests/*|/var/lib/k0s/*) case $f in *.yaml|*.yml|*.json) ;; *) continue;; esac;; esac
  n=$((n+1)); if [ "$n" -gt 200 ]; then echo "#CAP manifests"; break; fi
  h=$(sha256sum < "$f" 2>/dev/null) || continue
  v=${f#"$H"}; c
  printf "manifest\t%s\t%s\t%s\n" "$v" "${h%% *}" "$(stat -L -c "%s	%U:%a" "$f" 2>/dev/null)"
  head -c 1048576 "$f" 2>/dev/null | tr "{}," "\n\n\n" | awk "$Y"
done

# The network plugins run as root for every pod that starts. Only the files
# that are read count among their settings: others there hold keys that change
# by themselves.
T=
if command -v timeout >/dev/null 2>&1; then T="timeout 20"; fi
for d in /opt/cni/bin /var/lib/rancher/k3s/data/cni /var/snap/microk8s/current/opt/cni/bin \
  /etc/cni/net.d /var/lib/rancher/k3s/agent/etc/cni/net.d /var/snap/microk8s/current/args/cni-network; do
  if ! [ -d "$H$d" ]; then continue; fi
  l=$(cd "$H$d/" 2>/dev/null || exit 0
    set --
    case $d in
      */bin|*/data/cni) for f in *; do if [ -f "$f" ]; then set -- "$@" "$f"; fi; done;;
      *) for f in *.conf *.conflist *.json; do if [ -f "$f" ]; then set -- "$@" "$f"; fi; done;;
    esac
    if [ "$#" -eq 0 ]; then exit 0; fi
    if [ "$#" -gt 100 ]; then echo "#CAP"; exit 0; fi
    $T sha256sum -- "$@" 2>/dev/null || echo "#CAP")
  case $l in "") continue;; *"#CAP"*) echo "#CAP plugins"; continue;; esac
  h=$(printf "%s\n" "$l" | sha256sum)
  printf "plugins\t%s/\t%s\t%s\n" "$d" "$(printf "%s\n" "$l" | wc -l | tr -d " ")" "${h%% *}"
  printf "%s\n" "$l" | while IFS= read -r v; do c; h=${v%% *}; v=${v#* }; printf "line\t%s %s\n" "${v#?}" "$h"; done
done

# Who the kubelet lets in, from its settings files, the ones that win last.
K=$(cat <<"AWK"
{ gsub(/[\001-\037\177"]/, " "); sub(/^[ ]+/, ""); sub(/ #.*/, ""); if ($0 == "" || $0 ~ /^#/) next }
FLAGS == "" && /^[A-Za-z-]+\+? *:/ { sec = $0; sub(/\+? *:.*/, "", sec) }
FLAGS != "" || sec == "kubelet-arg" {
  l = $0
  while (match(l, /(anonymous-auth|authorization-mode|read-only-port)[ =]+[A-Za-z0-9,]+/)) {
    m = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
    k = m; sub(/[ =].*/, "", k); sub(/^[^ =]*[ =]+/, "", m)
    print "setting\t" F "\t" k "\t" m
  }
  next
}
/^anonymous *:/ { a = 3; next }
a-- > 0 && /^enabled *:/ { sub(/^[^:]*: */, ""); print "setting\t" F "\tanonymous-auth\t" substr($1, 1, 20); a = 0; next }
/^authorization *:/ { z = 3; next }
z-- > 0 && /^mode *:/ { sub(/^[^:]*: */, ""); print "setting\t" F "\tauthorization-mode\t" substr($1, 1, 40); z = 0; next }
/^readOnlyPort *:/ { sub(/^[^:]*: */, ""); print "setting\t" F "\tread-only-port\t" substr($1, 1, 20) }
AWK
)
g() { if [ -f "$1" ] && [ -r "$1" ]; then v=${1#"$H"}; c; head -c 262144 "$1" | tr "{}," "\n\n\n" | F=$v FLAGS=$2 awk "BEGIN { F = ENVIRON[\"F\"]; FLAGS = ENVIRON[\"FLAGS\"] } $K"; fi; }
for f in "$H"/var/lib/kubelet/config.yaml "$H"/etc/kubernetes/kubelet/config.json "$H"/etc/kubernetes/kubelet/kubelet-config.json \
  "$H"/var/lib/rancher/k3s/agent/etc/kubelet.conf.d/*.conf "$H"/var/lib/rancher/rke2/agent/etc/kubelet.conf.d/*.conf \
  "$H"/etc/rancher/k3s/config.yaml "$H"/etc/rancher/k3s/config.yaml.d/*.yaml "$H"/etc/rancher/rke2/config.yaml "$H"/etc/rancher/rke2/config.yaml.d/*.yaml; do g "$f" ""; done
for f in "$H"/var/lib/kubelet/kubeadm-flags.env "$H"/etc/default/kubelet "$H"/etc/sysconfig/kubelet "$H"/var/snap/microk8s/current/args/kubelet; do g "$f" y; done

# Credentials for the cluster that any account on the host can read: the file
# lets others read it, and so does every folder above it.
set --
for f in "$H"/etc/rancher/k3s/k3s.yaml "$H"/etc/rancher/rke2/rke2.yaml "$H"/etc/kubernetes/*.conf "$H"/etc/kubernetes/pki/*.key "$H"/etc/kubernetes/pki/etcd/*.key \
  "$H"/var/lib/kubelet/pki/*.pem "$H"/var/lib/rancher/k3s/server/token "$H"/var/lib/rancher/rke2/server/token \
  "$H"/var/lib/rancher/k3s/server/tls/*.key "$H"/var/lib/rancher/rke2/server/tls/*.key "$H"/var/lib/k0s/pki/*.conf "$H"/var/lib/k0s/pki/*.key \
  "$H"/var/snap/microk8s/current/credentials/*.config "$H"/root/.kube/config "$H"/home/*/.kube/config; do
  if [ -f "$f" ]; then set -- "$@" "$f"; fi
done
if [ "$#" -gt 0 ]; then
  find "$@" -prune -type f -perm -004 2>/dev/null | head -n 50 | while IFS= read -r f; do
    d=$f; o=1
    while [ -n "$o" ]; do
      d=${d%/*}
      if [ "$d" = "$H" ] || [ -z "$d" ]; then break; fi
      case $(stat -L -c %a "$d" 2>/dev/null) in *[1357]) ;; *) o=;; esac
    done
    if [ -z "$o" ]; then continue; fi
    v=${f#"$H"}; c
    printf "open\t%s\t%s\n" "$v" "$(stat -L -c "%U	%a" "$f" 2>/dev/null)"
  done
fi
echo "#END"
`

// Kubernetes reads what a Kubernetes node keeps on its own disk: its running
// containers, the pods it starts by itself, its network plugins, who its
// kubelet lets in, and credentials that are open to every account.
func Kubernetes() Command { return script("kubernetes", kubernetesScript, true) }
