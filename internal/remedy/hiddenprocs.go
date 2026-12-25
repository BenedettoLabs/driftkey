package remedy

// hiddenProcGuide is the response guide for P9, a hidden process.
func hiddenProcGuide(e map[string]string, pid string) *Guide {
	if point := e["mount_point"]; point != "" {
		return &Guide{
			Investigate: []Step{
				{Text: "See the mounts over /proc.", Command: "grep ' /proc/[0-9]' /proc/self/mountinfo"},
			},
			Contain: []Step{
				{Text: "Record the mount before you remove it.", Command: "sudo cat /proc/self/mountinfo | sudo tee /root/evidence-mounts-" + pid + ".txt >/dev/null"},
				{Text: "Remove the mount, which makes the process visible again, then see what it is.", Command: "sudo umount " + Quote(point) + " && ps -o pid,ppid,user,lstart,cmd -p " + pid},
				{Text: "See which program it runs and what it has open.", Command: "sudo ls -l /proc/" + pid + "/exe /proc/" + pid + "/cwd /proc/" + pid + "/fd"},
				{Text: "Save a copy of the program, then stop the process.", Command: "sudo cp /proc/" + pid + "/exe /root/evidence-" + pid + ".bin && sudo kill " + pid},
				{Text: "Find what made the mount (startup files, cron, services) and remove it."},
			},
			Verify: "Rescan the host: there should be no mount over /proc and the finding should be gone.",
			Note:   evidenceNote,
		}
	}
	return &Guide{
		Investigate: []Step{
			{Text: "Read the process by its number.", Command: "sudo cat /proc/" + pid + "/status; sudo ls -l /proc/" + pid + "/exe /proc/" + pid + "/cwd"},
			{Text: "Check for a library forced into every program.", Command: "sudo cat /etc/ld.so.preload"},
		},
		Contain: []Step{
			{Text: "Save a copy of the program.", Command: "sudo cp /proc/" + pid + "/exe /root/evidence-" + pid + ".bin"},
			{Text: "Treat the host as compromised. Cut it off from the network, once you have another way in such as a console, and rebuild it from a clean image."},
		},
		Verify: "Rescan the rebuilt host: the finding should not appear.",
		Note:   evidenceNote,
	}
}
