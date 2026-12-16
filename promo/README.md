# Promo video

`./make.sh` rebuilds the short promo video (about 50 seconds, 1080p, music, no voiceover) from the
real dashboard, so it can be regenerated whenever the interface changes.

What it does:

1. Scans the two lab VMs (see `lab/`), accepts them as a baseline, plants four attacks and scans again,
   all into a throwaway database in `promo/work/`.
2. Starts the dashboard on that database and takes screenshots over Chrome's DevTools protocol (`cdp.py`,
   `build_scenes.py`). Title cards and the terminal scene are drawn from HTML. The terminal scene is
   staged text, not a recording.
3. Makes a music track (`music.py`, default style pulse; also ambient, pluck and tension) and joins everything with Swift and AVFoundation (`render.swift`).
4. Removes the planted attacks and stops the dashboard.

Needs macOS, Google Chrome, Python 3, Swift, Go and the lab VMs (`lab/lab.sh up`). Set `CHROME` to use another
Chrome path and `DEMO_PORT` to use another port. The output (`driftkey-promo.mp4`) and the work folder are
not committed. The captions and scenes are edited in `build_scenes.py` and the timing in `render.swift`.

## Walkthrough video (about 2 minutes, 20 hosts)

`stage_fleet.sh` then `record.py` then `render2.swift` build a longer video: a backdoor on a web server, found,
triaged and resolved in the dashboard.

- `stage_fleet.sh` builds a 20-host database in `work/fleet.db`. `web-01` and `db-01` are the real lab VMs
  (scanned over SSH under those names). The other 18 hosts are made up by `seed/main.go`: their scan results are
  built in Go and saved the way a scan saves them, so they are not real machines. It also adds groups and a daily schedule.
- `record.py` drives the real dashboard over Chrome DevTools with a visible cursor, plants the `backdoor` lab
  scenario on both VMs, scans them live from the Scan buttons, posts an incident story as an assistant would
  (`seed story`), works through the response checklist, removes the attack, rescans and closes the incident.
  Cards come from `cards.py`. Text such as the lab host names and the Mac user name is replaced on screen.
- `swiftc -O render2.swift -o work/render2 && work/render2 work driftkey-walkthrough.mp4` joins the frames and
  `music.py` (set `MUSIC_DUR=200`) into the MP4.

The incident story in the video was written by `seed story`, not by a model run on the scan; it stands in for
what a connected assistant posts.
