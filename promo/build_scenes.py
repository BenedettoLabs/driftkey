import cdp, time, json, base64, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(HERE + '/work/scenes', exist_ok=True)
os.chdir(HERE + '/work')
PORT = os.environ.get('DEMO_PORT', '8777')
T = open('token.txt').read().strip()
p, ws = cdp.start(w=1600, h=900)
ws.call('Page.navigate', url='http://127.0.0.1:' + PORT + '/#token='+T); time.sleep(3)
logo = '<svg viewBox="0 0 24 24" fill="none" stroke="#8ea2ff" stroke-linejoin="round" stroke-linecap="round"><path d="M12 2.5 4.5 5.5v5.8c0 4.4 3.1 8.4 7.5 10.2 4.4-1.8 7.5-5.8 7.5-10.2V5.5z" stroke-width="1.8"/><circle cx="12" cy="10" r="2.2" stroke-width="1.8"/><path d="M12 12.2v4.6M12 14.6h2" stroke-width="1.8"/></svg>'
hexb = open(HERE + '/../docs/brand/benedettolabs.svg').read()
hexb = hexb[hexb.index('<svg'):]
CAP = """(function(t){var d=document.getElementById('vcap');if(d)d.remove();if(!t)return;d=document.createElement('div');d.id='vcap';
d.style.cssText='position:fixed;left:50%%;bottom:34px;transform:translateX(-50%%);background:rgba(15,23,42,.94);color:#fff;font:600 27px Inter,system-ui,sans-serif;padding:16px 30px;border-radius:14px;box-shadow:0 10px 30px rgba(0,0,0,.3);max-width:1300px;text-align:center;z-index:99999';
d.textContent=t;document.body.appendChild(d)})(%s)"""
def cap(t): cdp.js(ws, CAP % json.dumps(t))
def dash(hash_, name, caption, y=0):
    cdp.js(ws, "location.hash=%s" % json.dumps(hash_)); time.sleep(2.5)
    cdp.js(ws, "window.scrollTo(0,%d)" % y); time.sleep(0.8); cap(caption); time.sleep(0.4)
    cdp.shot(ws, 'scenes/%s.png' % name)
dash('#/incidents','d_incident','Related alerts across hosts become one incident',0)
dash('#/incidents','d_timeline','A timeline mapped to MITRE ATT&CK, built from what changed',560)
dash('#/incidents','d_respond','A step-by-step response checklist. Driftkey never changes your servers',1330)
dash('#/alerts','d_alerts','Context-rated alerts, so the quiet stuff stays quiet',0)
cap(None)

CSS = """<style>*{box-sizing:border-box;margin:0}body{width:1600px;height:900px;font-family:Inter,system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.dark{background:linear-gradient(135deg,#0b1020,#16224d);color:#fff}.light{background:#f4f6fb;color:#111827}
h1{font-size:92px;letter-spacing:-2px;font-weight:700}h2{font-size:64px;font-weight:700;letter-spacing:-1px;line-height:1.15;max-width:1300px}
p{font-size:34px;color:#c7d2fe;margin-top:22px;max-width:1200px;line-height:1.4}.light p{color:#475569}
.row{display:flex;align-items:center;gap:26px}.row svg{width:120px;height:120px;stroke:#8ea2ff}
ul{list-style:none;text-align:left;font-size:42px;line-height:1.5;font-weight:600}li:before{content:'\\2713';color:#4ade80;margin-right:22px}
.by{display:flex;align-items:center;gap:12px;margin-top:60px;font-size:28px;color:#a5b4fc}.by svg{width:46px;height:46px}
code{font-family:ui-monospace,Menlo,monospace}.url{font:600 46px ui-monospace,Menlo,monospace;color:#fff;background:rgba(255,255,255,.1);padding:18px 34px;border-radius:14px;margin-top:40px}
.term{width:1300px;background:#0d1117;border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,.5);text-align:left;overflow:hidden}.bar{background:#1f2630;padding:14px 20px;display:flex;gap:10px}.bar i{width:16px;height:16px;border-radius:50%%;display:block}
pre{font:30px/1.55 ui-monospace,Menlo,monospace;color:#d1d5db;padding:28px 34px;height:560px;white-space:pre-wrap}.g{color:#4ade80}.r{color:#f87171}.y{color:#fbbf24}.b{color:#60a5fa}.c{opacity:.7}
</style>"""
def card(name, cls, html):
    ws.call('Page.navigate', url='about:blank'); time.sleep(0.3)
    cdp.js(ws, "document.open();document.write(%s);document.close()" % json.dumps("<!doctype html><html><head>%s</head><body class='%s'>%s</body></html>" % (CSS, cls, html)))
    time.sleep(0.4); cdp.shot(ws, 'scenes/%s.png' % name)
card('c_title','dark',"<div class=row>%s<h1>Driftkey</h1></div><p>Find out if a Linux server is compromised.<br>Nothing to install on it.</p><div class=by>%s BenedettoLabs</div>" % (logo, hexb))
card('c_problem','dark',"<h2>Is that server compromised?</h2><p>You have SSH. You don't have an agent on every box, or a week to dig through logs.</p>")
card('c_feat','light',"<h2 style='margin-bottom:46px'>Built for defenders</h2><ul><li>Agentless: just SSH, read-only commands</li><li>Spots persistence, shells, hijacked processes</li><li>Baselines learn what is normal on each host</li><li>Your own AI assistant, or none at all</li></ul>")
card('c_end','dark',"<div class=row>%s<h1>Driftkey</h1></div><p>Open source. Apache 2.0.</p><div class=url>github.com/BenedettoLabs/driftkey</div><div class=by>%s Built by BenedettoLabs</div>" % (logo, hexb))
# terminal typing frames
lines = [
 ("$ driftkey scan web-01 db-01", None),
 ("Connecting over SSH (read-only commands only)...", 'c'),
 ("Collecting processes, sockets, users, cron, services, keys...", 'c'),
 ("", None),
 ("web-01   <span class=r>CRITICAL</span>  12 findings", None),
 ("db-01    <span class=y>HIGH</span>      7 findings", None),
 ("", None),
 ("<span class=b>Incident:</span> The same SSH key was added on 2 hosts", None),
]
def term(i, partial=None):
    out=[]
    for k,(t,c) in enumerate(lines[:i]):
        out.append(("<span class=%s>%s</span>"%(c,t)) if c else t)
    if partial is not None: out.append(partial+"<span class=c>_</span>")
    return "<div class=term><div class=bar><i style='background:#ff5f57'></i><i style='background:#febc2e'></i><i style='background:#28c840'></i></div><pre>%s</pre></div>" % "\n".join(out)
n=0
cmd=lines[0][0]
for k in range(0, len(cmd)+1, 3):
    card('t_%03d'%n,'dark',term(0, cmd[:k])); n+=1
for i in range(1,len(lines)+1):
    for _ in range(2): card('t_%03d'%n,'dark',term(i)); n+=1
print('term frames', n)
p.terminate()
