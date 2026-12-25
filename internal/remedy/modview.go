package remedy

// hiddenModuleGuide is the response guide for S11, a kernel module that hides
// itself.
func hiddenModuleGuide(e map[string]string) *Guide {
	// The kernel's messages are lost at a restart.
	save := Step{Text: "Save the lists of modules and the kernel's messages. A restart loses them.",
		Command: makeDir + "{ cat /proc/modules; ls /sys/module; sudo cat /proc/sys/kernel/tainted /proc/self/mountinfo; sudo dmesg; } 2>&1 | sudo tee " + saveDir + "/kernel.txt >/dev/null"}
	rebuild := Step{Text: "Do not trust anything this host says about itself. Cut it off from the network, once you have another way in such as a console, keep its disk (and memory, if you can) as evidence, change passwords and keys used on it, and rebuild it from a clean image."}
	name := e["name"]
	if name == "" { // only the mark on the kernel, or many
		return &Guide{
			Investigate: []Step{
				{Text: "See what the kernel said when the module was loaded.", Command: show("sudo dmesg | grep -iE 'taint|signature|module'")},
				{Text: "See which outside drivers are installed. One that was loaded and unloaded explains the mark.", Command: showAll("dkms status; ls -lt \"/lib/modules/$(uname -r)/updates\" \"/lib/modules/$(uname -r)/extra\"")},
				save,
				{Text: "Restart the host when you can and scan again. The mark is gone then, unless something loads the module again."},
			},
			Contain: []Step{{Text: "If nobody tried out or updated a driver, treat it as a hidden rootkit."}, rebuild},
			Verify:  "Rescan the host after a restart: the finding should be gone.",
			Note:    evidenceNote,
		}
	}
	g := &Guide{
		Investigate: []Step{
			{Text: "Compare the two lists yourself. The module should be in both.", Command: showAll("grep -F -- " + Quote(name+" ") + " /proc/modules; ls -d " + Quote("/sys/module/"+name))},
			{Text: "See whether something is mounted over the list.", Command: showAll("grep -F ' /proc/modules ' /proc/self/mountinfo || echo 'Nothing is mounted over it.'")},
			{Text: "Look for when it was loaded.", Command: showAll("sudo dmesg | grep -iF -- " + Quote(name))},
			save,
		},
		Contain: []Step{
			{Text: "Only if something is mounted over the list: take that off, which shows the kernel's own list again. Repeat this until it says that nothing is mounted.", Command: "sudo umount /proc/modules"},
			rebuild,
		},
		Verify: "Scan the rebuilt host. Unloading the module is no fix: whoever loaded it had full control of the kernel.",
		Note:   evidenceNote,
	}
	if moduleName.MatchString(name) {
		g.Investigate = append(g.Investigate, Step{Text: "Look for the module's file, and save a copy. A rootkit may have deleted it, or hide it.",
			Command: showAll(makeDir + "/sbin/modinfo " + name + " && sudo cp -p \"$(/sbin/modinfo -n " + name + ")\" " + saveDir + "/module-" + name)})
	}
	return g
}
