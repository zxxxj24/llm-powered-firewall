#!/usr/bin/env bash
# Phase-3 isolated acceptance run.
#
# Everything here runs inside the disposable WSL/Linux laboratory.  It does not
# touch the Windows host NICs or the user's Docker/Compose stack.  The output
# directory is committed as evidence.
set -uo pipefail

REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
VENV="${VENV:-/opt/phase3-venv}"
EVID="$REPO/docs/evidence/phase3"
SUMMARY="$EVID/summary.txt"
DB=llm_firewall_phase3
DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/$DB"
SOCK=/var/run/suricata/suricata-command.socket

# The lab control plane never uses :8000.  The Docker Compose backend publishes
# that port on the host and it is forwarded into WSL, so a lab API on 8000 would
# lose the bind while these checks silently hit the Compose container instead.
LAB_API_PORT="${LAB_API_PORT:-8100}"
export LAB_API_PORT
API="http://127.0.0.1:${LAB_API_PORT}/api/v1"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root in the disposable lab" >&2
  exit 2
fi

mkdir -p "$EVID"
: >"$SUMMARY"

record() { # status item note
  printf '%-16s | %-42s | %s\n' "$1" "$2" "$3" | tee -a "$SUMMARY"
}

code_of() {
  ip netns exec "$1" timeout "${3:-6}" curl -sS -o /dev/null -w '%{http_code}' "$2" 2>/dev/null || true
}

echo "== reset lab and database =="
"$REPO/gateway/lab/stop-services.sh" >/dev/null 2>&1 || true
"$REPO/gateway/lab/stop-control.sh" >/dev/null 2>&1 || true
"$REPO/gateway/lab/lab.sh" down >/dev/null 2>&1 || true
"$REPO/gateway/lab/lab.sh" up >"$EVID/01-topology.txt" 2>&1
rm -rf /var/log/phase3-lab /var/lib/phase3-lab
rm -f /var/lib/suricata/data/phase3-blocked.lst
su - postgres -c "dropdb --if-exists --force $DB" >/dev/null 2>&1 || true
su - postgres -c "createdb -O firewall $DB" >/dev/null 2>&1
(
  cd "$REPO"
  DATABASE_URL="$DATABASE_URL" "$VENV/bin/alembic" -c backend/alembic.ini upgrade head
) >"$EVID/02-migration.log" 2>&1
if grep -q "0006_decision_contract" "$EVID/02-migration.log"; then
  record PASS "数据库迁移到 0006" "见 02-migration.log"
else
  record FAIL "数据库迁移到 0006" "见 02-migration.log"
fi

echo "== start data plane and control plane =="
"$REPO/gateway/lab/start-services.sh" >"$EVID/03-start.log" 2>&1
sleep 3
# Wait for the unix socket, then clear any live dataset state.
for _ in $(seq 1 20); do
  suricatasc -c uptime /var/run/suricata/suricata-command.socket >/dev/null 2>&1 && break
  sleep 0.5
done
suricatasc -c "dataset-clear phase3_blocked ip" /var/run/suricata/suricata-command.socket \
  >/dev/null 2>&1 || true
api_ready=0
for _ in $(seq 1 30); do
  if curl -sf "$API/health" >/dev/null 2>&1; then api_ready=1; break; fi
  sleep 1
done
if [[ "$api_ready" -ne 1 ]]; then
  echo "WARNING: lab API not reachable at ${API} - see ${EVID}/03-start.log" >&2
fi

echo "== platform / interface evidence =="
{
  echo "=== kernel ==="
  uname -a
  echo "=== p3gw ==="
  ip netns exec p3gw ip -br addr
  ip netns exec p3gw ip -br link
  echo "=== tc mirror ==="
  ip netns exec p3gw tc -s filter show dev wan0 ingress
  ip netns exec p3gw tc -s filter show dev lan0 ingress
  echo "=== Suricata AF_PACKET IPS startup ==="
  grep -E "AF_PACKET IPS mode|Threads created|Engine started" /var/log/phase3-lab/suricata/suricata.log
  echo "=== Suricata version/build ==="
  suricata -V
  suricata --build-info | grep -E "AF_PACKET|NFQueue|version" | head -n 5
} >"$EVID/04-afpacket.txt" 2>&1
if grep -q "AF_PACKET IPS mode activated wan0->lan0" "$EVID/04-afpacket.txt" && \
   grep -q "AF_PACKET IPS mode activated lan0->wan0" "$EVID/04-afpacket.txt"; then
  record PASS "Suricata AF_PACKET IPS 双接口配对" "wan0->lan0 / lan0->wan0"
else
  record FAIL "Suricata AF_PACKET IPS 双接口配对" "见 04-afpacket.txt"
fi

echo "== baseline bidirectional forwarding =="
ip netns exec p3gw timeout 6 tcpdump -i wan0 -n -c 40 >"$EVID/05-wan0-capture.txt" 2>&1 &
ip netns exec p3gw timeout 6 tcpdump -i lan0 -n -c 40 >"$EVID/05-lan0-capture.txt" 2>&1 &
sleep 1
LAN2WAN=$(code_of p3cli http://203.0.113.10/)
WAN2LAN=$(code_of p3inet http://203.0.113.1/)
sleep 6
{
  echo "lan_to_wan_http=$LAN2WAN"
  echo "wan_to_lan_http=$WAN2LAN"
  echo "=== p3cli route ==="
  ip netns exec p3cli ip route
  echo "=== p3lan route ==="
  ip netns exec p3lan ip route
  echo "=== p3wan route/nat ==="
  ip netns exec p3wan ip route
  ip netns exec p3wan nft list ruleset
} >"$EVID/05-baseline.txt" 2>&1
if [[ "$LAN2WAN" == "200" && "$WAN2LAN" == "200" ]]; then
  record PASS "双向流量经过网关" "LAN->WAN=200, WAN->LAN=200"
else
  record FAIL "双向流量经过网关" "LAN->WAN=${LAN2WAN:-FAIL}, WAN->LAN=${WAN2LAN:-FAIL}"
fi

echo "== Suricata PASS / DROP / detection =="
NORMAL=$(code_of p3cli http://203.0.113.10/)
PASS_RULE=$(code_of p3cli http://203.0.113.10/phase3-pass-test)
DROP_RULE=$(code_of p3cli http://203.0.113.10/phase3-drop-test)
OUT_ATTACK=$(code_of p3cli "http://203.0.113.10/?id=1%20UNION%20SELECT")
IN_ATTACK=$(code_of p3inet "http://203.0.113.1/?id=1%20UNION%20SELECT")
sleep 2
DROP_TARGET_HITS=$(grep -c "phase3-drop-test" /var/log/phase3-lab/inet-http.log 2>/dev/null || true)
{
  echo "normal=$NORMAL"
  echo "pass_rule=$PASS_RULE"
  echo "drop_rule=$DROP_RULE"
  echo "outbound_attack_alert_only=$OUT_ATTACK"
  echo "inbound_attack_alert_only=$IN_ATTACK"
  echo "drop_rule_target_log_hits=$DROP_TARGET_HITS"
  echo "=== target log (p3inet) ==="
  cat /var/log/phase3-lab/inet-http.log 2>/dev/null || true
  echo "=== EVE alerts ==="
  python3 - <<'PY'
import json
path='/var/log/phase3-lab/suricata/eve.json'
for line in open(path,errors='replace'):
    try:r=json.loads(line)
    except Exception:continue
    if r.get('event_type')=='alert':
        a=r.get('alert') or {}
        print(r.get('timestamp'), a.get('signature'), a.get('action'),
              r.get('in_iface'), r.get('src_ip'), '->', r.get('dest_ip'))
PY
  echo "=== last stats ips ==="
  python3 - <<'PY'
import json
last=None
for line in open('/var/log/phase3-lab/suricata/eve.json',errors='replace'):
    try:r=json.loads(line)
    except Exception:continue
    if r.get('event_type')=='stats': last=r
if last:
    print(json.dumps(last.get('stats',{}).get('ips',{}),indent=2))
PY
  echo "=== fast.log ==="
  tail -n 10 /var/log/phase3-lab/suricata/fast.log 2>/dev/null || true
} >"$EVID/06-suricata-actions.txt" 2>&1

if [[ "$NORMAL" == "200" && "$PASS_RULE" == "200" ]]; then
  record PASS "Suricata PASS 正常转发" "normal=200, pass_rule=200"
else
  record FAIL "Suricata PASS 正常转发" "normal=$NORMAL, pass_rule=$PASS_RULE"
fi
if [[ "$DROP_RULE" != "200" && "$DROP_RULE" != "404" && "$DROP_TARGET_HITS" == "0" ]]; then
  record PASS "Suricata DROP 真实丢弃" "client fail, target log hits=0"
else
  record FAIL "Suricata DROP 真实丢弃" "drop=$DROP_RULE, target hits=$DROP_TARGET_HITS"
fi
if grep -q "PHASE2 SQLi UNION SELECT.*lan0" "$EVID/06-suricata-actions.txt" && \
   grep -q "PHASE2 SQLi UNION SELECT.*wan0" "$EVID/06-suricata-actions.txt"; then
  record PASS "Suricata 双向检测事件" "LAN->WAN 与 WAN->LAN 均有 SQLi 告警"
else
  record FAIL "Suricata 双向检测事件" "见 06-suricata-actions.txt"
fi

echo "== Zeek realtime logs =="
# Reuse the HTTP traffic already generated; add a DNS query and a TLS handshake.
ip netns exec p3cli python3 - <<'PY'
import socket
name=b"phase3.example"; q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
for part in name.split(b"."): q += bytes([len(part)])+part
q += b"\x00\x00\x01\x00\x01"
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1)
try: s.sendto(q,("203.0.113.10",53))
except OSError: pass
finally: s.close()
PY
ip netns exec p3cli timeout 6 openssl s_client -connect 203.0.113.10:443 \
  -servername phase3.example -brief </dev/null >/tmp/phase3-tls-client.log 2>&1 || true
for _ in $(seq 1 15); do
  [[ -s /var/log/phase3-lab/zeek/dns.log && -s /var/log/phase3-lab/zeek/ssl.log ]] && break
  sleep 1
done
{
  echo "=== tc mirror counters ==="
  ip netns exec p3gw tc -s filter show dev wan0 ingress | tail -n 8
  echo "=== zeek files ==="
  ls -la /var/log/phase3-lab/zeek
  echo "=== conn.log tail ==="
  tail -n 4 /var/log/phase3-lab/zeek/conn.log 2>/dev/null
  echo "=== dns.log tail ==="
  tail -n 2 /var/log/phase3-lab/zeek/dns.log 2>/dev/null
  echo "=== ssl.log tail ==="
  tail -n 2 /var/log/phase3-lab/zeek/ssl.log 2>/dev/null
  echo "=== http.log tail ==="
  tail -n 2 /var/log/phase3-lab/zeek/http.log 2>/dev/null
  echo "=== tls client ==="
  cat /tmp/phase3-tls-client.log
} >"$EVID/07-zeek-live.txt" 2>&1
if [[ -s /var/log/phase3-lab/zeek/conn.log && -s /var/log/phase3-lab/zeek/dns.log && -s /var/log/phase3-lab/zeek/ssl.log && -s /var/log/phase3-lab/zeek/http.log ]]; then
  record PASS "Zeek 实时 conn/dns/ssl/http" "四个日志均有内容"
else
  record PARTIAL "Zeek 实时 conn/dns/ssl/http" "见 07-zeek-live.txt"
fi

echo "== realtime event pipeline =="
sleep 4
{
  export PGPASSWORD=phase3-lab-password
  echo "=== counts by source/type ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select source,event_type,count(*) from security_events group by 1,2 order by 1,2;"
  echo "=== direction counts ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select source,traffic_direction,count(*) from security_events group by 1,2 order by 1,2;"
  echo "=== metadata sample ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select source,event_type,collector,ingress_interface,traffic_direction,action,verdict from security_events order by event_time desc limit 12;"
  echo "=== collector status ==="
  cat /var/lib/phase3-lab/event-collector-status.json
} >"$EVID/08-events-db.txt" 2>&1
if grep -q "suricata" "$EVID/08-events-db.txt" && grep -q "zeek" "$EVID/08-events-db.txt" && \
   grep -q "lan_to_wan" "$EVID/08-events-db.txt" && grep -q "wan_to_lan" "$EVID/08-events-db.txt"; then
  record PASS "实时事件进入 PostgreSQL" "Suricata/Zeek 双向事件与采集元数据入库"
else
  record FAIL "实时事件进入 PostgreSQL" "见 08-events-db.txt"
fi

echo "== Zeek dynamic block =="
suricatasc -c "dataset-clear phase3_blocked ip" "$SOCK" >/dev/null 2>&1 || true
ip netns exec p3cli python3 - <<'PY'
import socket, time
for port in range(10001, 10031):
    s=socket.socket(); s.settimeout(0.3)
    try: s.connect(("203.0.113.10", port))
    except OSError: pass
    finally: s.close()
    time.sleep(0.02)
PY
LOOKUP1=""
for _ in $(seq 1 30); do
  LOOKUP1=$(suricatasc -c "dataset-lookup phase3_blocked ip 10.10.1.2" "$SOCK" 2>/dev/null || true)
  if echo "$LOOKUP1" | grep -q '"return": "OK"'; then break; fi
  sleep 1
done
BLOCKED_CURL=$(code_of p3cli http://203.0.113.10/)
{
  export PGPASSWORD=phase3-lab-password
  echo "dataset_lookup=$LOOKUP1"
  echo "curl_after_block=${BLOCKED_CURL:-FAIL}"
  echo "=== policy ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select policy_id,source,action,state,selector,evidence_event_id,expires_at from policies order by created_at desc limit 3;"
  echo "=== enforcement ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select policy_id,executor,target,state,result from policy_enforcements order by created_at desc limit 3;"
  echo "=== anomaly + policy events ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select event_type,source,src_ip,label,action,verdict from security_events where event_type in ('behavior_anomaly','policy_action') order by event_time desc limit 6;"
  echo "=== dynamic drop alerts ==="
  python3 - <<'PY'
import json
for line in open('/var/log/phase3-lab/suricata/eve.json',errors='replace'):
    try:r=json.loads(line)
    except Exception:continue
    a=r.get('alert') or {}
    if 'dynamic blocked' in (a.get('signature') or ''):
        print(r.get('timestamp'), a.get('signature'), a.get('action'), r.get('src_ip'), '->', r.get('dest_ip'))
PY
  echo "=== detector/executor status ==="
  cat /var/lib/phase3-lab/detector-status.json
  cat /var/lib/phase3-lab/policy-executor-status.json
} >"$EVID/09-dynamic-block.txt" 2>&1
if echo "$LOOKUP1" | grep -q '"return": "OK"' && [[ "$BLOCKED_CURL" != "200" ]]; then
  record PASS "Zeek 异常事件触发动态阻断" "dataset 命中，阻断后 curl 失败"
else
  record FAIL "Zeek 异常事件触发动态阻断" "lookup=$LOOKUP1, curl=$BLOCKED_CURL"
fi

echo "== TTL auto-expiry =="
sleep 40
LOOKUP2=$(suricatasc -c "dataset-lookup phase3_blocked ip 10.10.1.2" "$SOCK" 2>/dev/null || true)
AFTER_TTL=$(code_of p3cli http://203.0.113.10/)
{
  export PGPASSWORD=phase3-lab-password
  echo "dataset_lookup_after_ttl=$LOOKUP2"
  echo "curl_after_ttl=${AFTER_TTL:-FAIL}"
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select policy_id,state,expires_at from policies where source='zeek' order by created_at desc limit 2;"
  cat /var/lib/phase3-lab/policy-executor-status.json
} >"$EVID/10-ttl-expiry.txt" 2>&1
if echo "$LOOKUP2" | grep -q 'not found' && [[ "$AFTER_TTL" == "200" ]]; then
  record PASS "策略 TTL 自动过期" "dataset 移除，流量恢复"
else
  record FAIL "策略 TTL 自动过期" "lookup=$LOOKUP2, curl=$AFTER_TTL"
fi

echo "== policy API / whitelist / revoke =="
"$VENV/bin/python" "$REPO/gateway/lab/api-policy-check.py" >"$EVID/11-api-policy.txt" 2>&1
if grep -q '"result": "PASS"' "$EVID/11-api-policy.txt"; then
  record PASS "策略 API / 白名单 / 撤销" "见 11-api-policy.txt"
else
  record FAIL "策略 API / 白名单 / 撤销" "见 11-api-policy.txt"
fi

echo "== DB outage resilience =="
"$REPO/gateway/lab/test-db-outage.sh" >"$EVID/12-db-outage.txt" 2>&1
if grep -q "db_down_curl=4" "$EVID/12-db-outage.txt" && \
   grep -q "spool_after=0" "$EVID/12-db-outage.txt" && \
   grep -q "db_up_curl=200" "$EVID/12-db-outage.txt"; then
  record PASS "数据库故障不影响转发并补写" "见 12-db-outage.txt"
else
  record FAIL "数据库故障不影响转发并补写" "见 12-db-outage.txt"
fi

echo "== Zeek failure isolation =="
"$REPO/gateway/lab/test-zeek-failure.sh" >"$EVID/13-zeek-failure.txt" 2>&1
if grep -q "zeek_down_curl_1=200" "$EVID/13-zeek-failure.txt" && \
   grep -q "zeek_up_curl=200" "$EVID/13-zeek-failure.txt"; then
  record PASS "Zeek 退出不影响 Suricata 转发" "见 13-zeek-failure.txt"
else
  record FAIL "Zeek 退出不影响 Suricata 转发" "见 13-zeek-failure.txt"
fi

echo "== Suricata failure behavior =="
"$REPO/gateway/lab/test-suricata-failure.sh" >"$EVID/14-suricata-failure.txt" 2>&1
if grep -q "suricata_down_curl=FAIL" "$EVID/14-suricata-failure.txt" && \
   grep -q "suricata_up_curl=200" "$EVID/14-suricata-failure.txt"; then
  record PASS "Suricata 退出为 fail-closed，重启恢复" "见 14-suricata-failure.txt"
else
  record FAIL "Suricata 退出为 fail-closed，重启恢复" "见 14-suricata-failure.txt"
fi

echo "== offline compatibility =="
"$REPO/gateway/lab/test-offline.sh" >"$EVID/15-offline.txt" 2>&1
if grep -q "offline_suricata=PASS" "$EVID/15-offline.txt" && \
   grep -q "offline_zeek=PASS" "$EVID/15-offline.txt"; then
  record PASS "原有离线 PCAP 检测" "见 15-offline.txt"
else
  record FAIL "原有离线 PCAP 检测" "见 15-offline.txt"
fi

echo "== Coraza adapter regression =="
if (
  cd "$REPO"
  export TEST_DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_test"
  "$VENV/bin/python" -m pytest backend/tests/test_detection.py::test_coraza_adapter_preserves_rules_and_outcomes -q
) >"$EVID/16-coraza.txt" 2>&1; then
  record PASS "Coraza 适配器/同步拒绝语义回归" "pytest 1 passed；未重启 Caddy 容器"
else
  record FAIL "Coraza 适配器/同步拒绝语义回归" "见 16-coraza.txt"
fi

echo "== LLM stub verdict closure =="
"$REPO/gateway/lab/test-llm-stub-closure.sh" >"$EVID/17-llm-stub-closure.txt" 2>&1
if grep -q "^result=PASS$" "$EVID/17-llm-stub-closure.txt"; then
  record PASS "LLM stub 研判闭环（目标端无记录）" "见 17-llm-stub-closure.txt"
else
  record FAIL "LLM stub 研判闭环（目标端无记录）" "见 17-llm-stub-closure.txt"
fi

echo "== final status =="
{
  echo "=== policies ==="
  export PGPASSWORD=phase3-lab-password
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select source,state,count(*) from policies group by 1,2 order by 1,2;"
  echo "=== events ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -c \
    "select source,count(*) from security_events group by 1 order by 1;"
  echo "=== service pids ==="
  ps -ef | grep -E 'uvicorn|collector.py|executor.py|detector.py|suricata|zeek -i' | grep -v grep
} >"$EVID/18-final-status.txt" 2>&1

record NOTE "证据目录" "$EVID"
echo
echo "Acceptance finished. Summary: $SUMMARY"
cat "$SUMMARY"
