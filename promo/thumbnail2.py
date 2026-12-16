"""Makes the walkthrough video's thumbnail (1280x720): 20 servers, one of them compromised."""
import cdp, time, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
logo = '<svg viewBox="0 0 24 24" fill="none" stroke="#8ea2ff" stroke-linejoin="round" stroke-linecap="round"><path d="M12 2.5 4.5 5.5v5.8c0 4.4 3.1 8.4 7.5 10.2 4.4-1.8 7.5-5.8 7.5-10.2V5.5z" stroke-width="1.8"/><circle cx="12" cy="10" r="2.2" stroke-width="1.8"/><path d="M12 12.2v4.6M12 14.6h2" stroke-width="1.8"/></svg>'
BAD = (6, 13)  # the video's attack reaches two hosts
tiles = ''.join('<div class="s%s"><i></i><b></b><b></b>%s</div>' % (' bad' if n in BAD else '', '<em>HACKED</em>' if n in BAD else '') for n in range(20))
html = """<!doctype html><meta charset=utf-8><style>
*{box-sizing:border-box;margin:0}body{width:1280px;height:720px;overflow:hidden;font-family:Inter,system-ui,sans-serif;color:#fff;
background:radial-gradient(900px 600px at 78%% 45%%,#1f2f7a 0%%,#0a0f1f 70%%);position:relative}
.grid{position:absolute;right:56px;top:92px;width:540px;display:grid;grid-template-columns:repeat(4,1fr);gap:18px}
.s{height:86px;border-radius:14px;background:#17213f;border:3px solid #2f3f73;position:relative;padding:20px 16px}
.s i{position:absolute;right:14px;top:14px;width:16px;height:16px;border-radius:50%%;background:#22c55e;box-shadow:0 0 12px #22c55e}
.s b{display:block;height:8px;width:56px;border-radius:4px;background:#3c4f8c;margin-bottom:14px}
.s.bad{background:#dc2626;border-color:#fff;transform:scale(1.34);box-shadow:0 0 0 8px rgba(220,38,38,.35),0 0 60px 18px rgba(239,68,68,.75);z-index:2}
.s.bad i,.s.bad b{display:none}
.s em{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-style:normal;font-weight:900;font-size:25px;letter-spacing:1px}
.t{position:absolute;left:56px;top:66px;width:620px}
.kick{display:inline-block;background:#dc2626;font-weight:800;font-size:34px;letter-spacing:2px;padding:8px 20px;border-radius:10px}
h1{white-space:nowrap;font-size:88px;line-height:1.04;font-weight:900;letter-spacing:-3px;margin-top:28px;text-transform:uppercase}
h1 span{color:#ff5a5a;display:block}
.sub{font-size:42px;font-weight:700;margin-top:30px;color:#c7d2fe}
.brand{position:absolute;left:56px;bottom:44px;display:flex;align-items:center;gap:16px;font-size:44px;font-weight:800}
.brand svg{width:64px;height:64px}
.badge{position:absolute;right:48px;bottom:40px;background:#16a34a;font-weight:800;font-size:34px;padding:12px 26px;border-radius:12px}
</style><body>
<div class=grid>%s</div>
<div class=t><div class=kick>FULL WALKTHROUGH</div><h1>20 servers.<span>1 backdoor.</span></h1><div class=sub>Watch it get caught.</div></div>
<div class=brand>%s Driftkey</div><div class=badge>FREE &amp; OPEN SOURCE</div></body>""" % (tiles, logo)
p, ws = cdp.start(w=1280, h=720)
ws.call('Emulation.setDeviceMetricsOverride', width=1280, height=720, deviceScaleFactor=1, mobile=False)
ws.call('Page.navigate', url='about:blank'); time.sleep(0.4)
cdp.js(ws, "document.open();document.write(%s);document.close()" % json.dumps(html)); time.sleep(1)
cdp.shot(ws, HERE + '/driftkey-walkthrough-thumbnail.png')
p.terminate()
