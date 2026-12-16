"""Records the 20-host walkthrough: drives the real dashboard with a visible cursor, scans
web-01 and db-01 live, and writes frames plus work/manifest.json for render2.swift.
Needs stage_fleet.sh to have run first."""
import cdp, time, json, os, subprocess, base64, math, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
W = HERE + '/work'; FR = W + '/frames'
shutil.rmtree(FR, ignore_errors=True); os.makedirs(FR)
T = open(W + '/token.txt').read().strip(); PORT = os.environ.get('DEMO_PORT', '8777')
p, ws = cdp.start(w=1600, h=900)
ws.call('Page.navigate', url='http://127.0.0.1:%s/#token=%s' % (PORT, T)); time.sleep(3)
J = lambda e: cdp.js(ws, e)
OVERLAY = r"""(function(){ if(window.__v) return; window.__v=1;
var c=document.createElement('div'); c.id='vcur'; c.style.cssText='position:fixed;left:800px;top:450px;width:30px;height:30px;z-index:100000;pointer-events:none';
c.innerHTML='<svg viewBox="0 0 24 24" width="30" height="30"><path d="M3 2l7 18 2.5-7.5L20 10z" fill="#fff" stroke="#111" stroke-width="1.5" stroke-linejoin="round"/></svg>'; document.body.appendChild(c);
var r=document.createElement('div'); r.id='vrip'; r.style.cssText='position:fixed;width:44px;height:44px;margin:-22px 0 0 -22px;border-radius:50%;border:4px solid #3b5bdb;z-index:99999;pointer-events:none;opacity:0;left:0;top:0'; document.body.appendChild(r);
function mask(){var w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT),n;while(n=w.nextNode()){var v=n.nodeValue;if(v.indexOf('nickb')>=0||v.indexOf('/Users/')>=0||v.indexOf('lima-lab')>=0){n.nodeValue=v.replace(/\/Users\/nickb[^\s"]*/g,'~/.ssh/config').replace(/nickb/g,'ubuntu').replace(/lima-lab-web/g,'web-01').replace(/lima-lab-db/g,'db-01')}}}
setInterval(mask,200);})()"""
CAP = """(function(t){var d=document.getElementById('vcap');if(d)d.remove();if(!t)return;d=document.createElement('div');d.id='vcap';
d.style.cssText='position:fixed;left:50%%;bottom:34px;transform:translateX(-50%%);background:rgba(15,23,42,.94);color:#fff;font:600 27px Inter,system-ui,sans-serif;padding:16px 30px;border-radius:14px;box-shadow:0 10px 30px rgba(0,0,0,.3);max-width:1300px;text-align:center;z-index:99998';
d.textContent=t;document.body.appendChild(d)})(%s)"""
items = []; clip = None; vt = 0.0; base = 0.0; n = 0; cx, cy = 800.0, 450.0


def overlay(): J(OVERLAY)


def begin(name):
    global clip, vt, base
    clip = {'kind': 'clip', 'name': name, 'frames': []}; vt = 0.0; base = time.time(); overlay()


def snap(fixed=None):
    """Takes a frame. Normally stamped with real elapsed time; with `fixed` the clip advances by
    that much instead, which is how waiting (a scan running) is sped up."""
    global vt, base, n
    now = time.time()
    if fixed is not None:
        vt += fixed; base = now - vt
    else:
        vt = now - base
    r = ws.call('Page.captureScreenshot', format='jpeg', quality=82)
    n += 1; fn = '%s/%05d.jpg' % (FR, n); open(fn, 'wb').write(base64.b64decode(r['data']))
    clip['frames'].append({'f': fn, 't': round(vt, 3)})


def end(hold=0.3):
    clip['dur'] = round(time.time() - base + hold, 3) if False else round(vt + hold, 3); items.append(clip)


def card(name, dur): items.append({'kind': 'card', 'file': '%s/wscenes/%s.png' % (W, name), 'dur': dur})
def cap(text): J(CAP % json.dumps(text))


def rec(sec):
    e = time.time() + sec
    while time.time() < e: snap()


def ease(u): return u * u * (3 - 2 * u)


def setcur(x, y): J("(function(){var c=document.getElementById('vcur');if(c){c.style.left=%f+'px';c.style.top=%f+'px'}})()" % (x, y))


def mv(x, y, dur=0.7):
    global cx, cy
    steps = max(4, int(dur * 7)); x0, y0 = cx, cy
    for i in range(1, steps + 1):
        u = ease(i / steps); setcur(x0 + (x - x0) * u, y0 + (y - y0) * u); snap()
    cx, cy = x, y


def where(expr):
    return J("(function(){var e=(%s);if(!e)return null;e.scrollIntoView({block:'center'});var r=e.getBoundingClientRect();return [r.left+r.width/2,r.top+r.height/2]})()" % expr)


def click(expr, dur=0.8, pause=0.4):
    pos = where(expr)
    if not pos: raise SystemExit('not found: ' + expr)
    rec(0.2); pos = where(expr); mv(pos[0], pos[1], dur)
    J("(function(){var r=document.getElementById('vrip');r.style.left='%fpx';r.style.top='%fpx';r.style.opacity='1';r.style.transition='none';r.style.transform='scale(.4)';requestAnimationFrame(function(){r.style.transition='all .45s';r.style.transform='scale(1.6)';r.style.opacity='0'})})()" % (pos[0], pos[1]))
    for t in ('mousePressed', 'mouseReleased'):
        ws.call('Input.dispatchMouseEvent', type=t, x=pos[0], y=pos[1], button='left', clickCount=1)
    rec(pause)


def scroll_to(y, dur=1.2):
    y0 = J("window.scrollY"); steps = max(4, int(dur * 7))
    for i in range(1, steps + 1):
        J("window.scrollTo(0,%f)" % (y0 + (y - y0) * ease(i / steps))); snap()


def go(h, wait=1.5):
    J("location.hash=%s" % json.dumps(h)); time.sleep(0.6); overlay(); rec(wait)


BTN = lambda text, nth=0: "Array.from(document.querySelectorAll('button')).filter(function(b){return b.textContent.trim()==%s&&b.offsetParent})[%d]" % (json.dumps(text), nth)
ROW = lambda host: "Array.from(document.querySelectorAll('tr')).find(function(t){var a=t.querySelector('a.host-alias');return a&&a.textContent.trim()==%s})" % json.dumps(host)


def scan_row(host, caption, show=4.0, scrolls=()):
    """Click Scan on a host row, wait for the scan results page, and linger on it."""
    cap(caption); click(ROW(host) + ".querySelector('button.btn-primary')")
    t0 = time.time()
    while time.time() - t0 < 150:
        if (J("location.hash") or '').startswith('#/scans'): break
        snap(0.25); time.sleep(1.0)
    rec(1.0); J("(function(){var o=document.getElementById('vcap');})()")
    for y in scrolls:
        scroll_to(y, 1.2); rec(1.5)
    rec(show)


def sh(*a):
    env = dict(os.environ, PATH=os.path.expanduser('~/.local/bin') + ':' + os.environ['PATH'])
    return subprocess.run(a, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)


# ---- Scene 1: the fleet
card('w_title', 4.0)
begin('fleet'); go('#/hosts', 1.0)
cap('20 hosts in one dashboard. Nothing installed on any of them.'); rec(2.5)
scroll_to(520, 2.5); rec(1.0); scroll_to(0, 1.5)
cap('Scanned on a schedule, each compared with its own baseline'); click(BTN('Groups and schedules')); rec(3.0)
click(BTN('All hosts')); cap('Incidents: nothing. Every host matches its baseline.')
click("Array.from(document.querySelectorAll('a')).filter(function(a){return a.textContent.trim()=='Incidents'&&a.offsetParent})[0]"); rec(3.0)
cap(None); end(0.3)
# ---- Scene 2: the attack (off camera)
card('w_time', 4.5)
sh('lab/lab.sh', 'cleanup', 'backdoor', 'web'); sh('lab/lab.sh', 'cleanup', 'backdoor', 'db')
sh('limactl', 'shell', 'lab-db', 'sudo', 'touch', '/run/backdoor-light')
sh('lab/lab.sh', 'attack', 'backdoor', 'web'); sh('lab/lab.sh', 'attack', 'backdoor', 'db')
sh('limactl', 'shell', 'lab-db', 'sudo', 'rm', '-f', '/run/backdoor-light'); time.sleep(3)
# ---- Scene 3: scan the two hosts
begin('scan'); go('#/hosts', 1.0); cap(None)
scan_row('web-01', 'Scan web-01: SSH in, read-only commands, compare to its baseline', 2.0)
cap('web-01: a reverse shell, a web shell, a new account, a key, a job and a service'); rec(2.0)
scroll_to(900, 2.0); rec(2.0); J("window.scrollTo(0,0)")
cap('Next: db-01, the database host'); go('#/hosts', 1.0)
scan_row('db-01', 'Scan db-01, the next server in the fleet', 3.0)
cap('2 of 20 hosts need attention'); go('#/hosts', 1.0); J("window.scrollTo(0,0)"); rec(2.5); cap(None); end(0.3)
sh(os.path.join(W, 'seed'), 'story', W + '/fleet.db')
# ---- Scene 4: the incident
begin('incident'); go('#/incidents', 1.5)
cap('Driftkey links the alerts across both hosts into one incident'); rec(3.0)
cap('Your AI assistant explains it: the built-in AI, or your own over MCP'); scroll_to(440, 1.5); rec(4.5)
cap('A timeline mapped to MITRE ATT&CK, built from what changed'); scroll_to(900, 2.0); rec(4.0)
scroll_to(1350, 2.0); rec(1.5); scroll_to(440, 1.0)
cap('Linked by the same SSH key and account on both hosts')
click("document.querySelector('summary')", 0.8, 0.6); rec(3.0)
click("document.querySelector('summary')", 0.5, 0.3); cap(None); end(0.3)
# ---- Scene 5: alerts and respond
begin('respond'); go('#/alerts', 1.2)
cap('Alerts are rated by context, so the noise stays low'); rec(3.0)
go('#/incidents', 1.2); cap('Then respond: a checklist in the order to work, with the commands')
J("window.scrollTo(0,0)"); scroll_to(1500, 2.0); rec(1.0)
click("Array.from(document.querySelectorAll('summary')).filter(function(s){return s.textContent.indexOf('How to respond')>=0})[0]", 0.9, 0.5); rec(3.5)
cap('Mark each step done as you go. Driftkey runs none of it.')
for i in range(3):
    click("document.querySelectorAll('input[type=checkbox]')[%d]" % i, 0.7, 0.4)
rec(2.0); cap(None); end(0.3)
# ---- Scene 6: contain, rescan, close
card('w_contain', 4.0)
sh('lab/lab.sh', 'cleanup', 'backdoor', 'web'); sh('lab/lab.sh', 'cleanup', 'backdoor', 'db'); time.sleep(3)
begin('close'); go('#/hosts', 1.0)
scan_row('web-01', 'Backdoor removed. Rescan web-01.', 3.0)
go('#/hosts', 1.0)
scan_row('db-01', 'Rescan db-01', 3.0)
go('#/incidents', 1.2); cap('Close it as resolved. Driftkey checks the threat is really gone first.')
J("window.scrollTo(0,0)"); scroll_to(2300, 2.0); rec(1.0)
click(BTN('Use it'), 0.9, 0.6); rec(1.5)
click(BTN('Resolved'), 0.9, 0.8); rec(1.0); click(BTN('Confirm: resolved'), 0.8, 0.8); rec(2.5)
cap('Resolved. The report is kept, and anything that comes back raises a new incident.')
J("window.scrollTo(0,0)"); rec(3.0); cap(None); end(0.3)
begin('final'); go('#/hosts', 1.0); cap('20 hosts. Back to quiet.'); rec(3.0); cap(None); end(0.3)
card('w_end', 6.0)
json.dump(items, open(W + '/manifest.json', 'w'))
p.terminate()
print('frames', n, 'items', len(items))
