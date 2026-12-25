package baseline

import (
	"encoding/json"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

// Installing software changes a host in dozens of places at once. An Install
// ties such a change to the package that made it, so that a person can look at
// them together. It never makes a change less serious or hides it.
//
// The packages' records are the host's own, and anyone with root can install a
// package they made. So it says where a change came from, not that it is good.
type Install struct {
	Package   string    `json:"package"`
	Installed time.Time `json:"installed"`
	// Group is the same for what was installed together, or ModuleGroup.
	Group string `json:"group"`
}

// ModuleGroup holds kernel modules that the host's own kernel packages brought.
// They are loaded when something needs them, long after they were installed.
const ModuleGroup = "kernel-modules"

// Evidence fields that say what brought a change.
const (
	EvidencePackage   = "from_package"
	EvidenceInstalled = "package_installed"
	EvidenceGroup     = "install_group"
)

const (
	// installSlack allows for a package put there while a scan was running.
	installSlack = 2 * time.Minute
	// installGap is the longest pause within one installation.
	installGap = 5 * time.Minute
)

// Installs explains changes by the packages installed since the last scan.
type Installs struct {
	owners   *collect.Owners
	byPath   map[string][]collect.OwnedFile
	packages map[string]collect.OwnedFile
	modules  map[string]collect.OwnedFile
	since    time.Duration
}

// NewInstalls reads which packages put what on the host. Since is the time that
// went by since the scan before this one; with none, nothing is explained.
func NewInstalls(o *collect.Owners, since time.Duration) *Installs {
	in := &Installs{owners: o, byPath: map[string][]collect.OwnedFile{}, packages: map[string]collect.OwnedFile{}, modules: map[string]collect.OwnedFile{}, since: since}
	if o == nil || o.Now.IsZero() {
		return in
	}
	for _, f := range o.Files {
		in.byPath[f.Path] = append(in.byPath[f.Path], f)
		if f.Module != "" {
			in.modules[f.Module] = f
		}
		if f.Installed.After(in.packages[f.Package].Installed) {
			in.packages[f.Package] = f
		}
	}
	return in
}

// isFresh compares the host's clock with itself, so that it may be wrong.
func (in *Installs) isFresh(at time.Time) bool {
	age := in.owners.Now.Sub(at)
	return age >= -installSlack && age <= in.since+installSlack
}

// file returns the packages that hold the file as it is.
func (in *Installs) file(p string) []collect.OwnedFile {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return nil
	}
	top, _, _ := strings.Cut(p[1:], "/")
	for _, m := range in.owners.Merged {
		if m == top {
			p = "/usr" + p
			break
		}
	}
	return in.byPath[p]
}

// holders returns the packages that hold an item, or make it. Open ports are
// left out: a program from a package opens ports for whoever starts it. So are
// the units of snaps, which snapd writes and no package has a copy of.
func (in *Installs) holders(it Item) []collect.OwnedFile {
	if in == nil || in.owners == nil || in.owners.Now.IsZero() {
		return nil
	}
	d := it.Data
	switch it.Kind {
	case KindUnit:
		if l := d["link"]; l != "" {
			// A second name for a unit that is itself the package's, and that the
			// unit asks for. The records do not say who made any other link.
			if unitAlias(d) {
				return in.file(l)
			}
			return nil
		}
		return in.file(d["path"])
	case KindFile:
		return in.file(d["path"])
	case KindProcessExe:
		return in.file(d["exe"])
	case KindUser:
		if o, ok := in.packages[d["name"]]; ok && serviceAccount(d) {
			return []collect.OwnedFile{o}
		}
	case KindModule:
		if o, ok := in.modules[d["name"]]; ok && d["taint"] == "" {
			return []collect.OwnedFile{o}
		}
	}
	return nil
}

// Explain finds what brought a new or changed item, for its drift finding. Only
// ordinary changes are explained: nothing serious, no detection, and only what
// the package itself holds or makes.
func (in *Installs) Explain(it Item, f checks.Finding) *Install {
	if in == nil || in.since <= 0 || f.Severity.Rank() >= checks.High.Rank() || !IsDrift(f) {
		return nil
	}
	for _, o := range in.holders(it) {
		i := &Install{Package: o.Package, Installed: o.Installed}
		if it.Kind == KindModule {
			i.Group = ModuleGroup
			return i
		}
		if in.isFresh(o.Installed) {
			return i
		}
	}
	return nil
}

// Still reports whether an item that waits for a decision is still what the
// package holds. When this scan could not tell, it is not.
func (in *Installs) Still(it Item, from *Install) bool {
	for _, o := range in.holders(it) {
		if o.Package == from.Package {
			return true
		}
	}
	return false
}

// GroupInstalls names the groups: packages installed within a few minutes of
// each other belong to one.
func GroupInstalls(list []*Install) {
	var by []*Install
	for _, i := range list {
		if i != nil && i.Group != ModuleGroup {
			by = append(by, i)
		}
	}
	sort.SliceStable(by, func(a, b int) bool { return by[a].Installed.Before(by[b].Installed) })
	group := ""
	for n, i := range by {
		if n == 0 || i.Installed.Sub(by[n-1].Installed) > installGap {
			group = "install-" + strconv.FormatInt(i.Installed.Unix(), 10)
		}
		i.Group = group
	}
}

// Note adds what brought the change to its finding.
func (i *Install) Note(f *checks.Finding) {
	if i == nil {
		return
	}
	f.Evidence[EvidencePackage], f.Evidence[EvidenceInstalled], f.Evidence[EvidenceGroup] = i.Package, i.Installed.UTC().Format(time.RFC3339), i.Group
}

// InstallGroup is what one installation changed on one host.
type InstallGroup struct {
	Group string `json:"group"`
	// Title leaves out the number of changes.
	Title string `json:"title"`
	// Packages are named with the one that changed the most first.
	Packages []string `json:"packages"`
	// Members are the places of the changes in the list they were found in.
	Members []int `json:"-"`
	Changes int   `json:"changes"`
}

// InstallGroups finds the installations in a list of changes on one host, given
// each one's group and package. A change alone is not a group.
func InstallGroups(n int, of func(int) (group, pkg string)) []InstallGroup {
	at := map[string]int{}
	var all []InstallGroup
	count := map[[2]string]int{}
	for i := range n {
		g, pkg := of(i)
		if g == "" {
			continue
		}
		k, ok := at[g]
		if !ok {
			k = len(all)
			at[g] = k
			all = append(all, InstallGroup{Group: g})
		}
		all[k].Members = append(all[k].Members, i)
		all[k].Changes++
		if count[[2]string{g, pkg}]++; count[[2]string{g, pkg}] == 1 {
			all[k].Packages = append(all[k].Packages, pkg)
		}
	}
	var out []InstallGroup
	for _, g := range all {
		if g.Changes < 2 {
			continue
		}
		sort.SliceStable(g.Packages, func(i, j int) bool {
			a, b := count[[2]string{g.Group, g.Packages[i]}], count[[2]string{g.Group, g.Packages[j]}]
			return a > b || a == b && g.Packages[i] < g.Packages[j]
		})
		g.Title = installTitle(g)
		out = append(out, g)
	}
	return out
}

func installTitle(g InstallGroup) string {
	names := strings.Join(g.Packages, ", ")
	if len(g.Packages) > 4 {
		names = strings.Join(g.Packages[:3], ", ") + " and " + strconv.Itoa(len(g.Packages)-3) + " more packages"
	}
	if g.Group == ModuleGroup {
		return "Newly loaded kernel modules from " + names
	}
	return "Installed or updated " + names
}

// Headline is the title with the number of changes.
func (g InstallGroup) Headline() string {
	return g.Title + ": " + strconv.Itoa(g.Changes) + " changes"
}

// ParseInstall reads an Install that was saved with an item; nil when there is
// none.
func ParseInstall(raw json.RawMessage) *Install {
	var i Install
	if len(raw) == 0 || json.Unmarshal(raw, &i) != nil || i.Package == "" || i.Group == "" {
		return nil
	}
	return &i
}

// InstallNote says what a group is and is not, for whoever decides on it.
const InstallNote = "Each program, service and file here has exactly the content its package holds, by the host's own package records, and nothing here is a detection or rated high. " +
	"Kernel modules and accounts are matched by name. That does not show who installed it: check that you know the packages."
