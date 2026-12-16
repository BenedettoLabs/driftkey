import socket, base64, os, json, struct, urllib.request, time, subprocess, sys
class WS:
    def __init__(s, url):
        host, rest = url[5:].split('/', 1)
        h, p = host.split(':'); s.k = socket.create_connection((h, int(p)))
        key = base64.b64encode(os.urandom(16)).decode()
        s.k.sendall(("GET /%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (rest, host, key)).encode())
        buf = b''
        while b'\r\n\r\n' not in buf: buf += s.k.recv(1)
        s.i = 0
    def send(s, o):
        d = json.dumps(o).encode(); m = os.urandom(4)
        n = len(d); hdr = b'\x81'
        if n < 126: hdr += bytes([0x80 | n])
        elif n < 65536: hdr += bytes([0x80 | 126]) + struct.pack('>H', n)
        else: hdr += bytes([0x80 | 127]) + struct.pack('>Q', n)
        s.k.sendall(hdr + m + bytes(b ^ m[i % 4] for i, b in enumerate(d)))
    def rd(s, n):
        b = b''
        while len(b) < n:
            c = s.k.recv(n - len(b))
            if not c: raise EOFError
            b += c
        return b
    def recv(s):
        data = b''
        while True:
            b1, b2 = s.rd(2); n = b2 & 127
            if n == 126: n = struct.unpack('>H', s.rd(2))[0]
            elif n == 127: n = struct.unpack('>Q', s.rd(8))[0]
            data += s.rd(n)
            if b1 & 0x80: return json.loads(data)
    def call(s, method, **params):
        s.i += 1; s.send({'id': s.i, 'method': method, 'params': params})
        while True:
            r = s.recv()
            if r.get('id') == s.i: return r.get('result', r)
def start(port=9333, w=1600, h=900, profile='profcdp'):
    C = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    p = subprocess.Popen([C, '--headless=new', '--disable-gpu', '--remote-debugging-port=%d' % port, '--user-data-dir=' + os.path.join(os.path.dirname(os.path.abspath(__file__)), 'work', profile), '--window-size=%d,%d' % (w, h), '--hide-scrollbars', 'about:blank'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            tabs = json.load(urllib.request.urlopen('http://127.0.0.1:%d/json' % port)); break
        except Exception: time.sleep(0.3)
    t = [x for x in tabs if x['type'] == 'page'][0]
    ws = WS(t['webSocketDebuggerUrl'])
    ws.call('Emulation.setDeviceMetricsOverride', width=w, height=h, deviceScaleFactor=1.2, mobile=False)
    return p, ws
def shot(ws, path):
    r = ws.call('Page.captureScreenshot', format='png')
    open(path, 'wb').write(base64.b64decode(r['data']))
def js(ws, expr):
    return ws.call('Runtime.evaluate', expression=expr, returnByValue=True, awaitPromise=True).get('result', {}).get('value')
