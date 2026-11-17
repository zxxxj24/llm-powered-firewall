#!/usr/bin/env bash
# Start the Phase-3 lab processes.  All packet-path processes run inside p3gw;
# the collector/executor/detector run in the host namespace and reach the
# gateway nftables table through "ip netns exec p3gw" (configured in JSON).
set -euo pipefail

REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
VENV="${VENV:-/opt/phase3-venv}"
LAB_LOG=/var/log/phase3-lab
LAB_STATE=/var/lib/phase3-lab
PID_DIR=/var/run/phase3-lab
DATABASE_URL="${DATABASE_URL:-postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase3}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root" >&2
  exit 2
fi
if ! ip netns list | awk '{print $1}' | grep -qx p3gw; then
  echo "ERROR: p3gw namespace missing; run gateway/lab/lab.sh up first" >&2
  exit 2
fi

"$REPO/gateway/lab/stop-services.sh" >/dev/null 2>&1 || true
# Also clean up a manually started lab instance that used a different pidfile.
pkill -f 'suricata .*phase3-lab.yaml' 2>/dev/null || true
pkill -f 'zeek -i zeek0' 2>/dev/null || true
pkill -f 'python3 -m http.server 80' 2>/dev/null || true
pkill -f 'openssl s_server -accept 443' 2>/dev/null || true
rm -f /var/run/p3-suricata.pid
rm -rf "$LAB_LOG" "$LAB_STATE" "$PID_DIR"
mkdir -p "$LAB_LOG"/{suricata,zeek,coraza} "$LAB_STATE" "$PID_DIR" /var/www/phase3 /var/www/phase3-inet
for dir in /var/www/phase3 /var/www/phase3-inet; do
  printf 'phase3 lab index\n' >"$dir/index.html"
  printf 'phase3 pass marker\n' >"$dir/phase3-pass-test"
  printf 'phase3 drop target (must never be logged)\n' >"$dir/phase3-drop-test"
  python3 -c "open('$dir/big.html','w').write('A'*2000)"
done

install -m 0644 "$REPO/configs/suricata/local.rules" /etc/suricata/rules/local.rules
install -m 0644 "$REPO/gateway/suricata/inline-test.rules" /etc/suricata/rules/inline-test.rules
install -m 0644 "$REPO/gateway/suricata/phase3-enforcement.rules" /etc/suricata/rules/phase3-enforcement.rules
install -m 0644 "$REPO/gateway/suricata/suricata-ips.yaml" /etc/suricata/phase3-lab.yaml
mkdir -p /var/lib/suricata/data

# HTTP targets: stderr logs are the target-side evidence for PASS/DROP.
# -u keeps stderr unbuffered so a log line lands the moment the request does;
# otherwise the acceptance counts can lag behind the data plane.
nohup ip netns exec p3lan python3 -u -m http.server 80 --bind 0.0.0.0 --directory /var/www/phase3 \
  >"$LAB_LOG/lan-http.log" 2>&1 &
echo $! >"$PID_DIR/http.pid"
nohup ip netns exec p3inet python3 -u -m http.server 80 --bind 0.0.0.0 --directory /var/www/phase3-inet \
  >"$LAB_LOG/inet-http.log" 2>&1 &
echo $! >"$PID_DIR/inet-http.pid"

# TLS target for Zeek ssl.log; the certificate is a disposable lab cert.
if [[ ! -f /var/www/phase3-inet/phase3.crt ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj '/CN=phase3.example' \
    -keyout /var/www/phase3-inet/phase3.key \
    -out /var/www/phase3-inet/phase3.crt >/dev/null 2>&1
fi
nohup ip netns exec p3inet openssl s_server -accept 443 \
  -cert /var/www/phase3-inet/phase3.crt -key /var/www/phase3-inet/phase3.key -www \
  >"$LAB_LOG/inet-tls.log" 2>&1 &
echo $! >"$PID_DIR/tls.pid"

# Suricata AF_PACKET IPS: config test first, then daemonise.
ip netns exec p3gw suricata -T -c /etc/suricata/phase3-lab.yaml \
  -s /etc/suricata/rules/inline-test.rules -k none \
  >"$LAB_LOG/suricata-config-test.log" 2>&1
ip netns exec p3gw suricata -c /etc/suricata/phase3-lab.yaml \
  -s /etc/suricata/rules/inline-test.rules -l "$LAB_LOG/suricata" \
  -D --pidfile "$PID_DIR/suricata.pid" -k none --af-packet \
  >"$LAB_LOG/suricata.stdout.log" 2>&1

# Zeek live analysis on the mirrored dummy interface.
(
  cd "$LAB_LOG/zeek"
  nohup ip netns exec p3gw /opt/zeek/bin/zeek -i zeek0 -C \
    "$REPO/gateway/zeek/realtime.zeek" \
    >"$LAB_LOG/zeek/zeek.stdout.log" 2>&1 &
  echo $! >"$PID_DIR/zeek.pid"
)

export PYTHONPATH="$REPO"
export DATABASE_URL
"$REPO/gateway/lab/start-control.sh"

echo "started; pid files in $PID_DIR"
for f in "$PID_DIR"/*.pid; do
  printf '%s: ' "$(basename "$f")"
  pid=$(cat "$f")
  if kill -0 "$pid" 2>/dev/null; then echo "running ($pid)"; else echo "NOT RUNNING ($pid)"; fi
done
