#!/usr/bin/env bash
# Makes a lab VM look like a messy real server: containers, a company's own
# program, developer and build tools, and web and application servers that
# start other programs. Everything is ordinary. Ubuntu and Debian only.
# The acmed program must be copied to /tmp/acmed first:
#   GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /tmp/acmed ./lab/provision/acmed
#   limactl copy /tmp/acmed lab-db:/tmp/acmed
#   limactl shell lab-db sudo bash -s < lab/provision/busy2.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt-get update -qq
apt-get install -y -qq docker.io podman uidmap slirp4netns nodejs default-jre-headless nginx php-fpm \
  postfix socat python3-venv busybox-static tmux screen rsync strace libjemalloc2 redis-server >/dev/null

for u in acme portal ci deploy; do id "$u" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$u"; done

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

# A company's own program, built outside the package system.
install -d /opt/acme/bin
install -m 755 /tmp/acmed /opt/acme/bin/acmed
unit acmed acme "/opt/acme/bin/acmed -addr 127.0.0.1:7000"

# A Python application with its own virtual environment, as container images
# and deploy tools build them.
install -d -o portal -g portal /srv/portal
[ -x /srv/portal/.venv/bin/python ] || runuser -u portal -- python3 -m venv --copies /srv/portal/.venv
unit portal portal "/srv/portal/.venv/bin/python -m http.server 8010 --bind 127.0.0.1 --directory /srv/portal"

# A Node service that starts a long job through a shell, and a build server
# written in Java that does the same.
install -d /srv/node-api /opt/ci
cat > /srv/node-api/index.js <<'APP'
require('child_process').exec('sleep 100000', () => {});
require('http').createServer((q, r) => r.end('api\n')).listen(3100, '127.0.0.1');
APP
# The build server also unpacks a native library into /tmp and deletes the
# file once it is loaded, as JNA and Netty do.
cat > /opt/ci/Agent.java <<'APP'
import java.nio.file.*;
public class Agent {
  public static void main(String[] a) throws Exception {
    Path lib = Files.createTempFile("libnative-", ".so");
    try (var s = Files.newDirectoryStream(Paths.get("/usr/lib/aarch64-linux-gnu"), "libz.so.1")) {
      for (Path p : s) Files.copy(p, lib, StandardCopyOption.REPLACE_EXISTING);
    }
    System.load(lib.toString());
    Files.delete(lib);
    new ProcessBuilder("sh", "-c", "sleep 100000; echo build").inheritIO().start().waitFor();
  }
}
APP
unit node-api www-data "/usr/bin/node /srv/node-api/index.js"
unit ci-agent ci "/usr/bin/java -Xmx64m /opt/ci/Agent.java"

# A Node service started with jemalloc forced in, as many Node and Ruby
# deployments do.
sed s/3100/3101/ /srv/node-api/index.js | grep -v exec > /srv/node-api/index2.js
cat > /etc/systemd/system/cache2.service <<UNIT
[Service]
User=www-data
Environment=LD_PRELOAD=libjemalloc.so.2
ExecStart=/usr/bin/node /srv/node-api/index2.js
[Install]
WantedBy=multi-user.target
UNIT
# A Python extension module in a virtual environment, loaded by a worker.
ext=/srv/portal/.venv/lib/python3/site-packages/speedups
install -d -o portal -g portal "$ext"
cp /usr/lib/aarch64-linux-gnu/libz.so.1 "$ext/_speedups.so"
chown portal:portal "$ext/_speedups.so"
unit pyworker portal "/srv/portal/.venv/bin/python -c \"import ctypes,time; ctypes.CDLL('$ext/_speedups.so'); time.sleep(10**6)\""

# A PHP page that runs a slow external tool, which is a shell started by the
# PHP workers.
install -d /var/www/app
echo '<?php shell_exec("sleep 100000");' > /var/www/app/slow.php
php_sock=$(ls /run/php/php*-fpm.sock | head -1)
cat > /etc/nginx/sites-enabled/app.conf <<CONF
server { listen 8080; root /var/www/app; location ~ \.php\$ { include snippets/fastcgi-php.conf; fastcgi_pass unix:$php_sock; fastcgi_read_timeout 1d; } }
CONF

# A port forwarder.
unit forward root "/usr/bin/socat TCP-LISTEN:5433,fork,reuseaddr TCP:127.0.0.1:22"

# Developer and build leftovers: tools that unpack themselves into hidden
# folders or temporary ones.
mk() { # user, path: put a program (a copy of node) at path
  install -d -o "$1" -g "$1" "$(dirname "$2")"; install -o "$1" -g "$1" -m 755 /usr/bin/node "$2"
}
mk deploy /home/deploy/.cache/puppeteer/chrome/linux-126/chrome-linux64/chrome
mk deploy /home/deploy/.cache/ms-playwright/chromium-1100/chrome-linux/chrome
mk deploy /home/deploy/.local/share/uv/python/cpython-3.12-linux/bin/python3.12
mk deploy /home/deploy/.local/bin/tool
mk deploy /home/deploy/.cargo/bin/rg
mk root /app/.venv/bin/python3
mk root /tmp/.mount_ab12cd/usr/bin/app
mk root /tmp/go-build2468013579/b001/exe/main
chown -R deploy:deploy /home/deploy

systemctl daemon-reload
fpm=$(systemctl list-unit-files --no-legend "php*-fpm.service" | awk "NR==1{print \$1}")
systemctl enable --now acmed portal node-api ci-agent forward nginx "$fpm" postfix docker cache2 pyworker >/dev/null
systemctl restart nginx

start() { # user, program...: run a program detached
  local u=$1; shift
  runuser -u "$u" -- setsid nohup "$@" </dev/null >/dev/null 2>&1 &
}
sleepjs='setInterval(()=>{},1e6)'
for p in /home/deploy/.cache/puppeteer/chrome/linux-126/chrome-linux64/chrome \
  /home/deploy/.cache/ms-playwright/chromium-1100/chrome-linux/chrome \
  /home/deploy/.local/share/uv/python/cpython-3.12-linux/bin/python3.12 /home/deploy/.local/bin/tool /home/deploy/.cargo/bin/rg; do
  start deploy "$p" -e "$sleepjs"
done
setsid nohup /app/.venv/bin/python3 -e "$sleepjs" </dev/null >/dev/null 2>&1 &
setsid nohup /tmp/.mount_ab12cd/usr/bin/app -e "$sleepjs" </dev/null >/dev/null 2>&1 &
setsid nohup /tmp/go-build2468013579/b001/exe/main -e "$sleepjs" </dev/null >/dev/null 2>&1 &
start deploy tmux new-session -d -s work

# An administrator tracing a service for a while.
systemd-run -q --unit dk-strace strace -p "$(pgrep -o -x nginx)" -o /dev/null || true

# A request that keeps a PHP worker busy, and a client that holds a
# connection open through the forwarder.
systemd-run -q --unit dk-slow-request curl -s --max-time 100000 http://127.0.0.1:8080/slow.php || true
systemd-run -q --unit dk-fwd-client python3 -c 'import socket,time; s=socket.create_connection(("127.0.0.1",5433)); time.sleep(10**6)' || true

# Containers, built from the VM's own busybox: a service, an interactive
# shell, a listener, and one under a normal user with podman.
d=$(mktemp -d); mkdir -p "$d/bin"; cp /bin/busybox "$d/bin/"
for a in sh sleep httpd nc; do ln -s busybox "$d/bin/$a"; done
tar -C "$d" -c . > /tmp/rootfs.tar
docker image inspect lab/busybox >/dev/null 2>&1 || docker import - lab/busybox < /tmp/rootfs.tar >/dev/null
run() { docker inspect "$1" >/dev/null 2>&1 || docker run -d --restart=always --name "$@" >/dev/null; }
run svc -p 8089:80 lab/busybox /bin/httpd -f -p 80
run shell -it lab/busybox /bin/sh
run listener lab/busybox /bin/sh -c 'while true; do nc -l -p 9000 >/dev/null; done'
loginctl enable-linger deploy
sleep 3
runuser -u deploy -- env XDG_RUNTIME_DIR=/run/user/$(id -u deploy) sh -c '
  cd; podman import - lab/busybox < /tmp/rootfs.tar >/dev/null 2>&1 || exit 0
  podman run -d --name pod1 lab/busybox /bin/sleep 100000 >/dev/null 2>&1 || true' || true
