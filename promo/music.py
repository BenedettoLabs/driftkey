"""Synthesizes the background music. Usage: music.py [style]  (ambient, pulse, pluck, tension)
Writes work/music.wav. Set MUSIC_OUT to write somewhere else."""
import wave, struct, math, random, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(os.path.join(HERE, 'work'), exist_ok=True)
STYLE = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('MUSIC_STYLE', 'pulse')
SR = 44100; DUR = float(os.environ.get("MUSIC_DUR", "52")); N = int(SR * DUR)
random.seed(3)
buf = [0.0] * N
TAU = 2 * math.pi

def tone(f, t0, d, amp, att=0.01, rel=0.2, harm=(1, .3, .15), vib=0):
    for i in range(max(0, int(t0 * SR)), min(N, int((t0 + d + rel) * SR))):
        t = i / SR - t0
        env = min(1, t / att) if t < d else max(0, 1 - (t - d) / rel)
        v = 0
        for k, h in enumerate(harm, 1): v += h * math.sin(TAU * f * k * t + (vib * math.sin(TAU * 5 * t) if vib else 0))
        buf[i] += amp * env * v

def kick(t0, amp=0.9):
    for i in range(max(0, int(t0 * SR)), min(N, int((t0 + 0.28) * SR))):
        t = i / SR - t0
        f = 45 + 90 * math.exp(-t * 28)
        buf[i] += amp * math.exp(-t * 9) * math.sin(TAU * f * t)

def hat(t0, amp=0.12, d=0.05):
    prev = 0
    for i in range(max(0, int(t0 * SR)), min(N, int((t0 + d) * SR))):
        t = i / SR - t0
        n = random.uniform(-1, 1); hp = n - prev; prev = n
        buf[i] += amp * hp * math.exp(-t * 70)

def pluck(f, t0, amp=0.25, d=1.2):
    L = int(SR / f); ring = [random.uniform(-1, 1) for _ in range(L)]
    for i in range(max(0, int(t0 * SR)), min(N, int((t0 + d) * SR))):
        j = (i - int(t0 * SR)) % L
        ring[j] = 0.5 * (ring[j] + ring[(j + 1) % L]) * 0.998
        buf[i] += amp * ring[j]

def pad(chords, length, amp):
    t = 0; k = 0
    while t < DUR:
        for f in chords[k % len(chords)]: tone(f, t, length, amp, att=1.2, rel=1.5)
        t += length + 0.1; k += 1

A = {  # note frequencies
 'A1': 55, 'F1': 43.65, 'C2': 65.4, 'G1': 49, 'A2': 110, 'F2': 87.3, 'C3': 130.8, 'G2': 98,
 'E3': 164.8, 'A3': 220, 'C4': 261.6, 'E4': 329.6, 'G3': 196, 'B3': 246.9, 'D4': 293.7, 'G4': 392, 'F3': 174.6, 'F4': 349.2, 'A4': 440, 'C5': 523.3}
prog = [('A1', ['A2', 'C3', 'E3']), ('F1', ['F2', 'A2', 'C3']), ('C2', ['C3', 'E3', 'G3']), ('G1', ['G2', 'B3', 'D4'])]

if STYLE == 'ambient':
    pad([[110, 164.8, 220, 261.6], [87.3, 130.8, 174.6, 261.6], [130.8, 196, 261.6, 329.6], [98, 146.8, 196, 246.9]], 6.4, .05)
elif STYLE == 'pulse':       # steady electronic beat, 112 bpm
    beat = 60 / 112; bar = beat * 4
    pad([[A[x] for x in c[1]] for c in prog], bar * 2 - .2, .03)
    t = 0; b = 0
    while t < DUR - 2:
        if t > 4: kick(t, .8)
        if t > 8: hat(t + beat / 2); 
        if t > 12:
            for s in range(2): hat(t + beat * s / 2 + beat / 4, .06, .03)
        chord = prog[(int(t // (bar * 2))) % 4]
        if t > 4: tone(A[chord[0]], t, beat * .45, .22, att=.005, rel=.12, harm=(1, .6, .4))
        if t > 4: tone(A[chord[0]], t + beat / 2, beat * .4, .16, att=.005, rel=.12, harm=(1, .6, .4))
        t += beat; b += 1
elif STYLE == 'pluck':       # gentle plucked arpeggios, 92 bpm
    beat = 60 / 92; bar = beat * 4
    pad([[A[x] for x in c[1]] for c in prog], bar * 2 - .2, .025)
    t = 0; k = 0
    while t < DUR - 3:
        chord = prog[(int(t // (bar * 2))) % 4]
        notes = [A[chord[1][0]], A[chord[1][1]], A[chord[1][2]], A[chord[1][1]] * 2]
        pluck(notes[k % 4], t, .22 if t > 3 else .12)
        if k % 8 == 0: pluck(A[chord[0]] * 2, t, .3, 2)
        t += beat / 2; k += 1
else:                        # tension: drone, heartbeat, risers, sparse bells
    pad([[55, 82.4, 110], [51.9, 77.8, 103.8]], 12, .07)
    t = 0
    while t < DUR - 3:
        kick(t, .45); kick(t + .22, .3); t += 1.3
    for k, t in enumerate([6, 14, 22, 30, 38, 44]):
        tone([880, 659, 784, 988, 740, 1175][k], t, 1.5, .04, att=.01, rel=2.5, harm=(1, .5, .2, .1))
    for s in (10, 26, 40):  # risers
        prev = 0
        for i in range(int(s * SR), min(N, int((s + 6) * SR))):
            u = (i / SR - s) / 6; n = random.uniform(-1, 1); prev = prev * (1 - .05 - .3 * u) + n * (.05 + .3 * u)
            buf[i] += .35 * prev * u * u

m = max(abs(x) for x in buf)
fade = lambda i: min(1, i / (SR * 2), (N - i) / (SR * 3))
out = os.environ.get('MUSIC_OUT') or os.path.join(HERE, 'work', 'music.wav')
w = wave.open(out, 'wb'); w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR)
data = bytearray()
for i, x in enumerate(buf):
    v = int(32767 * 0.6 * x / m * fade(i)); data += struct.pack('<hh', v, v)
w.writeframes(bytes(data)); w.close()
