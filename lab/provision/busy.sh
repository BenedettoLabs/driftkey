#!/usr/bin/env bash
# Makes a lab VM look like a server that has been in use for a while, to find
# false alarms. Everything here is ordinary. Ubuntu and Debian only:
#   limactl shell lab-web sudo bash -s < lab/provision/busy.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt-get update -qq
apt-get install -y -qq nodejs postgresql redis-server php-fpm docker.io postfix fail2ban \
  prometheus-node-exporter supervisor default-jre-headless python3-venv tmux busybox-static >/dev/null

# Three small applications, each run the way its language usually is.
mkdir -p /opt/shop /opt/api /opt/reports /opt/worker
cat > /opt/shop/server.js <<'APP'
require('http').createServer((q, r) => r.end('shop\n')).listen(3000, '127.0.0.1');
APP
cat > /opt/reports/Server.java <<'APP'
import com.sun.net.httpserver.HttpServer;
public class Server {
  public static void main(String[] a) throws Exception {
    HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 8081), 0).start();
  }
}
APP
[ -d /opt/api/venv ] || python3 -m venv /opt/api/venv
cat > /opt/worker/worker.sh <<'APP'
#!/bin/sh
while :; do sleep 30; done
APP
chmod 755 /opt/worker/worker.sh

unit() { # name, user, command
  cat > "/etc/systemd/system/$1.service" <<UNIT
[Unit]
Description=$1
[Service]
User=$2
ExecStart=$3
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
}
unit shop www-data "/usr/bin/node /opt/shop/server.js"
unit reports www-data "/usr/bin/java -Xmx64m /opt/reports/Server.java"
unit api www-data "/opt/api/venv/bin/python -m http.server 8000 --bind 127.0.0.1 --directory /opt/api"
cat > /etc/supervisor/conf.d/worker.conf <<'UNIT'
[program:worker]
command=/opt/worker/worker.sh
user=deploy
UNIT

# A socket-activated helper: systemd hands a script the connection itself.
cat > /opt/worker/status.py <<'APP'
import time
print("ok", flush=True)
time.sleep(86400)
APP
cat > /etc/systemd/system/status.socket <<'UNIT'
[Socket]
ListenStream=127.0.0.1:9191
Accept=yes
[Install]
WantedBy=sockets.target
UNIT
cat > "/etc/systemd/system/status@.service" <<'UNIT'
[Service]
ExecStart=/usr/bin/python3 /opt/worker/status.py
StandardInput=socket
UNIT

systemctl daemon-reload
systemctl enable --now shop reports api status.socket supervisor redis-server postgresql \
  docker postfix fail2ban prometheus-node-exporter >/dev/null 2>&1
systemctl restart supervisor

# A monitoring check holds a connection open to the helper.
systemctl reset-failed dk-monitor 2>/dev/null || true
systemctl is-active -q dk-monitor || systemd-run -q --unit dk-monitor \
  /usr/bin/python3 -c 'import socket,time; s=socket.create_connection(("127.0.0.1",9191)); time.sleep(10**6)'

# Containers, built from the VM's own busybox.
if ! docker image inspect lab/busybox >/dev/null 2>&1; then
  d=$(mktemp -d); mkdir -p "$d/bin"; cp /bin/busybox "$d/bin/"
  for a in sh sleep httpd; do ln -s busybox "$d/bin/$a"; done
  tar -C "$d" -c . | docker import - lab/busybox >/dev/null
fi
docker inspect cache >/dev/null 2>&1 || docker run -d --restart=always --name cache lab/busybox /bin/sleep 1000000 >/dev/null
docker inspect web2 >/dev/null 2>&1 || docker run -d --restart=always --name web2 -p 8088:80 lab/busybox /bin/httpd -f -p 80 >/dev/null

# A developer's leftovers: an editor server and a version manager, both in
# hidden folders, and a terminal session left open.
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
for d in /home/deploy/.vscode-server/bin/1a2b3c /home/deploy/.nvm/versions/node/v22/bin; do
  mkdir -p "$d"; cp -f /usr/bin/node "$d/node"
done
chown -R deploy:deploy /home/deploy/.vscode-server /home/deploy/.nvm
runuser -u deploy -- sh -c '
  cd
  setsid nohup .vscode-server/bin/1a2b3c/node -e "setInterval(()=>{},1e6)" </dev/null >/dev/null 2>&1 &
  setsid nohup .nvm/versions/node/v22/bin/node -e "setInterval(()=>{},1e6)" </dev/null >/dev/null 2>&1 &
  tmux has-session 2>/dev/null || tmux new-session -d -s work
  printf "%s\n" "30 2 * * * /opt/worker/worker.sh --once >/dev/null 2>&1" | crontab -
'
