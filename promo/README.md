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
