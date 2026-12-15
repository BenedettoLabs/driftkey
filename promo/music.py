import wave, struct, math, random, os
os.makedirs(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'work'), exist_ok=True)
SR=44100; DUR=52.0; N=int(SR*DUR)
random.seed(3)
buf=[0.0]*N
def note(f, t0, d, amp, att=1.2, rel=1.5):
    for i in range(int(t0*SR), min(N,int((t0+d+rel)*SR))):
        t=i/SR-t0
        env=min(1,t/att) if t<d else max(0,1-(t-d)/rel)
        buf[i]+=amp*env*(math.sin(2*math.pi*f*t)+0.3*math.sin(2*math.pi*f*2*t+0.4)+0.15*math.sin(2*math.pi*f*3*t))
chords=[(110,164.8,220,261.6),(87.3,130.8,174.6,261.6),(130.8,196,261.6,329.6),(98,146.8,196,246.9)]
t=0;k=0
while t<DUR:
    for f in chords[k%4]: note(f,t,6.4,0.05)
    t+=6.5;k+=1
# soft pulse arpeggio
arp=[[220,261.6,329.6,392],[174.6,220,261.6,349.2],[261.6,329.6,392,523.3],[196,246.9,293.7,392]]
t=8.0;k=0
while t<DUR-3:
    chord=arp[(int(t//6.5))%4]
    note(chord[k%4],t,0.35,0.035,att=0.02,rel=0.6); t+=0.8125;k+=1
m=max(abs(x) for x in buf); 
fade=lambda i: min(1,i/(SR*2), (N-i)/(SR*3))
w=wave.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'work', 'music.wav'),'wb'); w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR)
out=bytearray()
for i,x in enumerate(buf):
    v=int(32767*0.55*x/m*fade(i)); out+=struct.pack('<hh',v,v)
w.writeframes(bytes(out)); w.close()
