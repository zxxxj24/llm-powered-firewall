#!/usr/bin/env bash
set -euo pipefail
ip netns exec p3cli python3 - <<'PY'
import socket, time
for port in range(10001, 10031):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.3)
    try:
        s.connect(("203.0.113.10", port))
    except OSError:
        pass
    finally:
        s.close()
    time.sleep(0.02)
print("scan sent")
PY
sleep 3
