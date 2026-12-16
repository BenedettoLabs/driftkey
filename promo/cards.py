"""Title and caption cards for the walkthrough video, drawn in a separate headless Chrome."""
import cdp, time, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = HERE + '/work/wscenes'; os.makedirs(OUT, exist_ok=True)
logo = '<svg viewBox="0 0 24 24" fill="none" stroke="#8ea2ff" stroke-linejoin="round" stroke-linecap="round"><path d="M12 2.5 4.5 5.5v5.8c0 4.4 3.1 8.4 7.5 10.2 4.4-1.8 7.5-5.8 7.5-10.2V5.5z" stroke-width="1.8"/><circle cx="12" cy="10" r="2.2" stroke-width="1.8"/><path d="M12 12.2v4.6M12 14.6h2" stroke-width="1.8"/></svg>'
hexb = open(HERE + '/../docs/brand/benedettolabs.svg').read(); hexb = hexb[hexb.index('<svg'):]
CSS = """<style>*{box-sizing:border-box;margin:0}body{width:1600px;height:900px;font-family:Inter,system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;background:linear-gradient(135deg,#0b1020,#16224d);color:#fff}
h1{font-size:84px;letter-spacing:-2px;font-weight:700;line-height:1.1;max-width:1350px}h2{font-size:64px;font-weight:700;letter-spacing:-1px;line-height:1.15;max-width:1300px}
p{font-size:34px;color:#c7d2fe;margin-top:26px;max-width:1200px;line-height:1.4}.big{font:800 190px ui-monospace,Menlo,monospace;color:#ff5a5a;letter-spacing:-6px}
.row{display:flex;align-items:center;gap:26px;margin-bottom:30px}.row svg{width:110px;height:110px}.by{display:flex;align-items:center;gap:12px;margin-top:56px;font-size:28px;color:#a5b4fc}.by svg{width:46px;height:46px}
.url{font:600 46px ui-monospace,Menlo,monospace;color:#fff;background:rgba(255,255,255,.1);padding:18px 34px;border-radius:14px;margin-top:40px}</style>"""
CARDS = {
 'w_title': "<div class=row>%s<h2 style='font-size:92px'>Driftkey</h2></div><h2 style='font-size:58px'>Hunting a backdoor across 20 servers</h2><p>Scan, triage and respond. Nothing installed on any of them.</p><div class=by>%s BenedettoLabs</div>" % (logo, hexb),
 'w_time': "<div class=big>02:14</div><h2>An attacker exploits the web app on web-01 and leaves a backdoor behind</h2><p>A web shell, a reverse shell, a new account, an SSH key, a cron job and a service. Then they move to db-01.</p>",
 'w_contain': "<h2>Contain it. Remove it. Rescan.</h2><p>Driftkey tells you what to do. It never changes your servers.</p>",
 'w_end': "<div class=row>%s<h1>Driftkey</h1></div><p>Free and open source. Apache 2.0.</p><div class=url>github.com/BenedettoLabs/driftkey</div><div class=by>%s Built by BenedettoLabs</div>" % (logo, hexb),
}
if __name__ == '__main__':
    p, ws = cdp.start(port=9334, w=1600, h=900, profile='profcards')
    for name, html in CARDS.items():
        ws.call('Page.navigate', url='about:blank'); time.sleep(0.3)
        cdp.js(ws, "document.open();document.write(%s);document.close()" % json.dumps("<!doctype html><html><head>%s</head><body>%s</body></html>" % (CSS, html)))
        time.sleep(0.5); cdp.shot(ws, '%s/%s.png' % (OUT, name))
    p.terminate()
