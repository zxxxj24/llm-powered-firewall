#!/usr/bin/env bash
# Step 3 closure: a stub LLM verdict must produce an *observed* block.
#
# Chain under test:
#   low-confidence event -> analysis queue -> StubLLMClient verdict
#     -> policy centre (approved) -> executor -> Suricata dataset
#     -> independent target-side observation
#
# The stub is a test double, not a model.  The verdict is *scripted* here on
# purpose: a stub exists to make the outcome deterministic, and calling it a
# judgement would be exactly the fabrication AGENTS.md forbids.
#
# Target-side proof is a line-count delta on the target's own HTTP log:
#   - the blocked client adds no line;
#   - a control client from another address does add one, which proves the
#     counter is live rather than merely quiet.
set -u
REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
VENV="${VENV:-/opt/phase3-venv}"
DB=llm_firewall_phase3
API="http://127.0.0.1:${LAB_API_PORT:-8100}/api/v1"
EVENT_ID="llm-stub-closure-1"
DEDUPE="llm:${EVENT_ID}"
TARGET="203.0.113.10"
TARGET_LOG=/var/log/phase3-lab/inet-http.log
SOCK=/var/run/suricata/suricata-command.socket

export PGPASSWORD=phase3-lab-password
export PYTHONPATH="$REPO"
export DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/$DB"
export DATA_ROOT="$REPO/data"
export SAMPLE_DIR="$REPO/data/test_samples"
export LLM_PROVIDER=stub

q() { psql -h 127.0.0.1 -U firewall -d "$DB" -tAc "$1" 2>/dev/null | tr -d '[:space:]'; }
code() { ip netns exec "$1" timeout 6 curl -sS -o /dev/null -w '%{http_code}' "http://${TARGET}/" 2>/dev/null || true; }
hits() { local n; n=$(grep -c "GET /" "$TARGET_LOG" 2>/dev/null); printf '%s' "${n:-0}"; }

suricatasc -c "dataset-clear phase3_blocked ip" "$SOCK" >/dev/null 2>&1 || true
psql -h 127.0.0.1 -U firewall -d "$DB" -q -c "
  delete from policy_enforcements where policy_id in (select policy_id from policies where dedupe_key='$DEDUPE');
  delete from policies where dedupe_key='$DEDUPE';
  delete from analysis_requests where event_id='$EVENT_ID';
  delete from security_events where event_id='$EVENT_ID';
" >/dev/null 2>&1 || true

# A low-confidence event: attack label with no native enforcement, so the
# routing decision is llm_review and an analyst opinion is required.
psql -h 127.0.0.1 -U firewall -d "$DB" -q -c "
  insert into security_events
    (id, event_id, event_time, source, event_type, protocol, src_ip, src_port,
     dst_ip, dst_port, severity, label, attack_type, action, verdict,
     confidence, event_confidence, decision_route, analysis_status, normalized_data)
  values
    (gen_random_uuid(), '$EVENT_ID', now(), 'suricata', 'ids_alert', 'TCP',
     '10.10.1.2', 40444, '$TARGET', 80, 7, 'attack', 'sql_injection', 'alert',
     'unknown', 0.60, 0.60, 'llm_review', 'not_required',
     '{\"engine\":\"suricata\",\"assessment\":\"signature_alert\"}'::jsonb)
" >/dev/null 2>&1

queued=$(cd "$REPO" && "$VENV/bin/python" - <<'PY'
from backend.db.session import SessionLocal
from backend.policy.analysis import queue_pending_analysis

with SessionLocal() as db:
    count = queue_pending_analysis(db)
    db.commit()
print(count)
PY
)

# Script the stub verdict so the scenario is deterministic and clearly a test.
psql -h 127.0.0.1 -U firewall -d "$DB" -q -c "
  update analysis_requests set request_payload = request_payload || jsonb_build_object(
    'stub_verdict', jsonb_build_object(
      'verdict', 'malicious',
      'confidence', 0.95,
      'rationale', 'lab scripted stub verdict for closure test',
      'recommended_action', 'block'))
  where event_id='$EVENT_ID';
" >/dev/null 2>&1

worker_json=$(cd "$REPO" && "$VENV/bin/python" -m backend.llm.worker --once --event-id "$EVENT_ID" 2>&1 | tail -n 1)

approved=""
for _ in $(seq 1 20); do
  approved=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
  [[ -n "$approved" ]] && break
  sleep 0.5
done

active_state=""
for _ in $(seq 1 30); do
  active_state=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
  [[ "$active_state" == "active" ]] && break
  sleep 0.5
done

policy_id=$(q "select policy_id from policies where dedupe_key='$DEDUPE' limit 1;")
dataset_lookup=$(suricatasc -c "dataset-lookup phase3_blocked ip 10.10.1.2" "$SOCK" 2>&1 | tr '\n' ' ')
enforcement=""
[[ -n "$policy_id" ]] && enforcement=$(q "select state from policy_enforcements where policy_id='$policy_id' order by created_at desc limit 1;")

# Target-side observation: the blocked client must not reach the target, the
# control client must, and the counter must actually tick.
hits_before=$(hits)
blocked_curl=$(code p3cli)
sleep 2
hits_after_block=$(hits)
control_curl=$(code p3lan)
sleep 2
hits_after_control=$(hits)
blocked_delta=$((hits_after_block - hits_before))
control_delta=$((hits_after_control - hits_after_block))

revoke_http=""
final_state=""
restored_curl=""
if [[ -n "$policy_id" ]]; then
  revoke_http=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST "$API/policies/${policy_id}/revoke" 2>/dev/null || true)
  for _ in $(seq 1 30); do
    final_state=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
    [[ "$final_state" == "revoked" ]] && break
    sleep 0.5
  done
  restored_curl=$(code p3cli)
fi
suricatasc -c "dataset-clear phase3_blocked ip" "$SOCK" >/dev/null 2>&1 || true

result=FAIL
if [[ "$approved" == "approved" ]] && \
   [[ "$active_state" == "active" ]] && \
   [[ "$enforcement" == "applied" ]] && \
   [[ "$dataset_lookup" == *"item found"* ]] && \
   [[ "$blocked_curl" != "200" ]] && \
   [[ "$blocked_delta" -eq 0 ]] && \
   [[ "$control_curl" == "200" ]] && \
   [[ "$control_delta" -ge 1 ]] && \
   [[ "$revoke_http" == "200" ]] && \
   [[ "$final_state" == "revoked" ]] && \
   [[ "$restored_curl" == "200" ]]; then
  result=PASS
fi

echo "result=${result}"
echo "queued=${queued}"
echo "worker=${worker_json}"
echo "approved_state=${approved:-none}"
echo "active_state=${active_state:-none}"
echo "enforcement_state=${enforcement:-none}"
echo "dataset_lookup=${dataset_lookup}"
echo "blocked_curl=${blocked_curl:-FAIL}"
echo "blocked_target_delta=${blocked_delta}"
echo "control_ip_curl=${control_curl:-FAIL}"
echo "control_target_delta=${control_delta}"
echo "revoke_http=${revoke_http:-FAIL}"
echo "final_state=${final_state:-none}"
echo "restored_curl=${restored_curl:-FAIL}"
echo "=== policy ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select policy_id,source,state,confidence,evidence_event_id,ttl_seconds from policies where dedupe_key='$DEDUPE';"
echo "=== analysis request ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select event_id,status,confidence,event_confidence,llm_confidence,llm_verdict,model,prompt_version from analysis_requests where event_id='$EVENT_ID';"
echo "=== enforcement ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select policy_id,executor,target,state,result from policy_enforcements where policy_id='${policy_id:-00000000-0000-0000-0000-000000000000}' order by created_at;"
echo "=== target log tail ==="
tail -n 6 "$TARGET_LOG" 2>/dev/null || true
