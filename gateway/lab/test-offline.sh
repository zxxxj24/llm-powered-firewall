#!/usr/bin/env bash
# Verify that the phase-2 offline PCAP paths still work with the same rule and
# log adapters.  This does not regenerate or replace the sample.
set -uo pipefail
REPO=/mnt/d/Code_WorkSpace/llm-powered-firewall
VENV=/opt/phase3-venv
BASE=/var/log/phase3-lab/offline
rm -rf "$BASE"
mkdir -p "$BASE/suricata" "$BASE/zeek"

echo "=== offline Suricata ==="
suricata -r "$REPO/data/test_samples/phase2_mixed.pcap" \
  -c /etc/suricata/suricata.yaml \
  -S "$REPO/configs/suricata/local.rules" \
  -l "$BASE/suricata" --runmode single -k none \
  >"$BASE/suricata.stdout.log" 2>"$BASE/suricata.stderr.log"
SURICATA_RC=$?
echo "suricata_rc=$SURICATA_RC"
echo "eve_lines=$(wc -l < "$BASE/suricata/eve.json" 2>/dev/null || echo 0)"
echo "alert_lines=$(grep -c '"event_type":"alert"' "$BASE/suricata/eve.json" 2>/dev/null || true)"

echo "=== offline Zeek ==="
(
  cd "$BASE/zeek"
  /opt/zeek/bin/zeek -r "$REPO/data/test_samples/phase2_mixed.pcap" "$REPO/configs/zeek/json.zeek"
) >"$BASE/zeek.stdout.log" 2>"$BASE/zeek.stderr.log"
ZEEK_RC=$?
echo "zeek_rc=$ZEEK_RC"
for f in conn.log dns.log http.log ssl.log; do
  if [[ -f "$BASE/zeek/$f" ]]; then
    echo "$f=$(wc -l < "$BASE/zeek/$f")"
  else
    echo "$f=missing"
  fi
done

echo "=== backend adapters ==="
(
  cd "$REPO"
  export PYTHONPATH=.
  "$VENV/bin/python" - <<'PY'
import uuid
from pathlib import Path
from backend.detection.adapters import parse_suricata, parse_zeek
base=Path('/var/log/phase3-lab/offline')
s=parse_suricata(base/'suricata', str(uuid.uuid4()))
print(f'offline_suricata_alerts={s.alert_count} raw={s.raw_event_count} errors={len(s.parse_errors)}')
if s.alert_count > 0:
    print('offline_suricata=PASS')
else:
    print('offline_suricata=FAIL')
z=parse_zeek(base/'zeek', str(uuid.uuid4()))
print(f'offline_zeek_events={len(z.events)} raw={z.raw_event_count} errors={len(z.parse_errors)}')
if z.events:
    print('offline_zeek=PASS')
else:
    print('offline_zeek=FAIL')
PY
) >"$BASE/adapter.txt" 2>&1
cat "$BASE/adapter.txt"
