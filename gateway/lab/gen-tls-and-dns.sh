#!/usr/bin/env bash
set -euo pipefail
CERT=/var/www/p3inet/phase3.crt
KEY=/var/www/p3inet/phase3.key
if [[ ! -f "$CERT" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj '/CN=phase3.example' -keyout "$KEY" -out "$CERT" >/dev/null 2>&1
fi
# TLS server on the simulated Internet host.
pkill -f 'openssl s_server.*443' 2>/dev/null || true
ip netns exec p3inet nohup openssl s_server -accept 443 -cert "$CERT" -key "$KEY" -www \
  >/tmp/p3inet-tls.log 2>&1 &
echo $! >/tmp/p3inet-tls.pid
sleep 1
# DNS query (UDP/53) from the LAN client; no answer is needed for Zeek to log it.
ip netns exec p3cli python3 - <<'PY'
import socket, struct
name = b"phase3.example"
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
for part in name.split(b"."):
    q += bytes([len(part)]) + part
q += b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
try:
    s.sendto(q, ("203.0.113.10", 53))
except OSError:
    pass
finally:
    s.close()
PY
# TLS client from the LAN client.
ip netns exec p3cli timeout 6 openssl s_client -connect 203.0.113.10:443 \
  -servername phase3.example -brief </dev/null >/tmp/p3cli-tls.log 2>&1 || true
sleep 2
echo "=== dns.log ==="
tail -n 3 /var/log/phase3-lab/zeek/dns.log 2>/dev/null || echo "no dns.log"
echo "=== ssl.log ==="
tail -n 3 /var/log/phase3-lab/zeek/ssl.log 2>/dev/null || echo "no ssl.log"
echo "=== tls client ==="
cat /tmp/p3cli-tls.log
