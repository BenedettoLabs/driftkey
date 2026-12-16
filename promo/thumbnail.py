"""Makes the YouTube thumbnail (1280x720) from a dashboard scene. Run after build_scenes.py."""
import cdp, time, json, base64, os
HERE = os.path.dirname(os.path.abspath(__file__))
img = base64.b64encode(open(HERE + '/work/scenes/d_incident.png', 'rb').read()).decode()
logo = '<svg viewBox="0 0 24 24" fill="none" stroke="#8ea2ff" stroke-linejoin="round" stroke-linecap="round"><path d="M12 2.5 4.5 5.5v5.8c0 4.4 3.1 8.4 7.5 10.2 4.4-1.8 7.5-5.8 7.5-10.2V5.5z" stroke-width="1.8"/><circle cx="12" cy="10" r="2.2" stroke-width="1.8"/><path d="M12 12.2v4.6M12 14.6h2" stroke-width="1.8"/></svg>'
html = """<!doctype html><meta charset=utf-8><style>
*{box-sizing:border-box;margin:0}body{width:1280px;height:720px;overflow:hidden;font-family:Inter,system-ui,sans-serif;color:#fff;
background:radial-gradient(900px 600px at 85%% 40%%,#26398a 0%%,#0b1020 70%%);position:relative}
.frame{position:absolute;right:40px;top:150px;width:600px;height:430px;overflow:hidden;border-radius:18px;box-shadow:0 30px 80px rgba(0,0,0,.7),0 0 0 3px rgba(255,255,255,.12);transform:perspective(1600px) rotateY(-10deg) rotateZ(1deg)}
.frame img{position:absolute;left:-262px;top:-282px;width:1824px}
.t{position:absolute;left:56px;top:70px;width:640px}
.kick{display:inline-block;background:#dc2626;color:#fff;font-weight:800;font-size:30px;letter-spacing:2px;padding:8px 20px;border-radius:10px}
h1{font-size:112px;line-height:.98;font-weight:900;letter-spacing:-3px;margin-top:26px;text-transform:uppercase}
h1 span{color:#ff5a5a}
.sub{font-size:42px;font-weight:700;margin-top:30px;color:#c7d2fe;line-height:1.15}
.brand{position:absolute;left:56px;bottom:44px;display:flex;align-items:center;gap:16px;font-size:44px;font-weight:800}
.brand svg{width:64px;height:64px}
.badge{position:absolute;right:48px;bottom:40px;background:#16a34a;color:#fff;font-weight:800;font-size:34px;padding:12px 26px;border-radius:12px}
</style><body>
<div class=frame><img src="data:image/png;base64,%s"></div>
<div class=t><div class=kick>BACKDOOR FOUND</div><h1>Is your server <span>hacked?</span></h1><div class=sub>Find out over SSH.<br>No agent needed.</div></div>
<div class=brand>%s Driftkey</div><div class=badge>FREE &amp; OPEN SOURCE</div></body>""" % (img, logo)
p, ws = cdp.start(w=1280, h=720)
ws.call('Emulation.setDeviceMetricsOverride', width=1280, height=720, deviceScaleFactor=1, mobile=False)
ws.call('Page.navigate', url='about:blank'); time.sleep(0.4)
cdp.js(ws, "document.open();document.write(%s);document.close()" % json.dumps(html)); time.sleep(1)
cdp.shot(ws, HERE + '/driftkey-thumbnail.png')
p.terminate()
