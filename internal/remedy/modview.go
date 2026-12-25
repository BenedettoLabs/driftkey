package remedy

// hiddenModuleGuide is the response guide for S11, a kernel module that hides
// itself.
func hiddenModuleGuide(e map[string]string) *Guide {
	q := Quote
	rebuild := Step{Text: "Do not trust anything this host says about itself. Cut it off from the network, keep its disk (and memory, if you can) as evidence, change passwords and keys used on it, and rebuild it from a clean image."}
	name := e["name"]
	if name == "" { // only the mark on the kernel, or many
		return &Guide{
			Investigate: []Step{
				{Text: "See what the kernel said when the module was loaded.", Command: "sudo journalctl -k -b --no-pager | grep -iE 'taint|signature|module'"},
				{Text: "See which outside drivers are installed. One that was loaded and unloaded explains the mark.", Command: "dkms status; ls -lt /lib/modules/$(uname -r)/updates /lib/modules/$(uname -r)/extra 2>/dev/null"},
				{Text: "Restart the host when you can and scan again. The mark is gone then, unless something loads the module again."},
			},
			Contain: []Step{{Text: "If nobody tried out or updated a driver, treat it as a hidden rootkit."}, rebuild},
			Verify:  "Rescan the host after a restart: the finding should be gone.",
			Note:    evidenceNote,
		}
	}
	return &Guide{
		Investigate: []Step{
			{Text: "Compare the two lists yourself.", Command: "grep -- " + q("^"+name+" ") + " /proc/modules; ls -d " + q("/sys/module/"+name)},
			{Text: "See whether something is mounted over the list.", Command: "grep /proc/modules /proc/self/mountinfo"},
			{Text: "Look for the module's file and when it was loaded.", Command: "modinfo -- " + q(name) + "; sudo journalctl -k --no-pager | grep -iF -- " + q(name)},
		},
		Contain: []Step{rebuild},
		Verify:  "Scan the rebuilt host. Unloading the module is no fix: whoever loaded it had full control of the kernel.",
		Note:    evidenceNote,
	}
}
