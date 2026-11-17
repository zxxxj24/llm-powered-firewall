#!/usr/bin/env bash
# Step 4: the *real model* closure, as an opt-in evidence run.
#
# Deliberately NOT part of run-acceptance.sh: automatic acceptance must stay
# reproducible without an API key or network egress, and a model that answers
# 'suspicious' today must not turn a regression suite red.
#
# What it proves when it passes:
#   real deepseek verdict -> policy centre -> approved -> executor -> dataset
#     -> the blocked client adds no line to the target log, the control client does
#
# Requirements:
#   - lab running (gateway/lab/lab.sh up && start-services.sh)
#   - LLM_API_KEY in the environment, or in /root/.llm_key (chmod 600)
#   - WSL can reach api.deepseek.com
set -u
REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
VENV="${VENV:-/opt/phase3-venv}"
EVID="$REPO/docs/evidence/step4"
DB=llm_firewall_phase3
EVENT_ID="llm-real-closure-1"
DEDUPE="llm:${EVENT_ID}"
TARGET="203.0.113.10"
TARGET_LOG=/var/log/phase3-lab/inet-http.log
SOCK=/var/run/suricata/suricata-command.socket

mkdir -p "$EVID"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root inside the disposable lab" >&2
  exit 2
fi

if [[ -z "${LLM_API_KEY:-}" && -r /root/.llm_key ]]; then
  # Strip CR/LF and any UTF-8 BOM: PowerShell pipes the key with a BOM, and a BOM
  # inside an HTTP header makes httpx fail with a UnicodeEncodeError.
  LLM_API_KEY=$(tr -d '\357\273\277\r\n' </root/.llm_key)
fi
if [[ -z "${LLM_API_KEY:-}" ]]; then
  echo "skipped: no LLM_API_KEY (set it, or write it to /root/.llm_key)"
  echo "nothing was called and nothing was measured"
  exit 2
fi

if ! curl -sS -m 8 -o /dev/null https://api.deepseek.com/ 2>/dev/null; then
  echo "skipped: WSL cannot reach api.deepseek.com"
  exit 2
fi

export LLM_ENABLED=true
export LLM_PROVIDER="${LLM_PROVIDER:-deepseek}"
export LLM_MODEL="${LLM_MODEL:-deepseek-flash}"
export LLM_PROMPT_VERSION="${LLM_PROMPT_VERSION:-policy-v1}"
export LLM_API_KEY
export PGPASSWORD=phase3-lab-password
export PYTHONPATH="$REPO"
export DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/$DB"

q() { psql -h 127.0.0.1 -U firewall -d "$DB" -tAc "$1" 2>/dev/null | tr -d '[:space:]'; }
code() { ip netns exec "$1" timeout 6 curl -sS -o /dev/null -w '%{http_code}' "http://${TARGET}/" 2>/dev/null || true; }
hits() { local n; n=$(grep -c "GET /" "$TARGET_LOG" 2>/dev/null); printf '%s' "${n:-0}"; }

cleanup() {
  local pid st
  pid=$(q "select policy_id from policies where dedupe_key='$DEDUPE' limit 1;")
  if [[ -n "$pid" ]]; then
    st=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
    if [[ "$st" == "approved" || "$st" == "active" ]]; then
      curl -sS -m 5 -o /dev/null -X POST \
        "http://127.0.0.1:${LAB_API_PORT:-8100}/api/v1/policies/${pid}/revoke" 2>/dev/null || true
      sleep 1
    fi
  fi
  suricatasc -c "dataset-clear phase3_blocked ip" "$SOCK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

suricatasc -c "dataset-clear phase3_blocked ip" "$SOCK" >/dev/null 2>&1 || true
psql -h 127.0.0.1 -U firewall -d "$DB" -q -c "
  delete from policy_enforcements where policy_id in (select policy_id from policies where dedupe_key='$DEDUPE');
  delete from policies where dedupe_key='$DEDUPE';
  delete from analysis_requests where event_id='$EVENT_ID';
  delete from security_events where event_id='$EVENT_ID';
" >/dev/null 2>&1 || true

# A low-confidence HTTP alert **with the request as evidence** - the shape the
# fixed Suricata adapter now emits.  No scripted verdict anywhere.
psql -h 127.0.0.1 -U firewall -d "$DB" -q -c "
  insert into security_events
    (id, event_id, event_time, source, event_type, protocol, src_ip, src_port,
     dst_ip, dst_port, severity, label, attack_type, action, verdict,
     confidence, event_confidence, decision_route, analysis_status, normalized_data)
  values
    (gen_random_uuid(), '$EVENT_ID', now(), 'suricata', 'ids_alert', 'TCP',
     '10.10.1.2', 40444, '$TARGET', 80, 9, 'attack', 'sql_injection', 'alert',
     'unknown', 0.85, 0.85, 'llm_review', 'not_required',
     jsonb_build_object(
       'engine','suricata','assessment','signature_alert',
       'signature','PHASE2 SQLi UNION SELECT','signature_id',9000102,
       'action','allowed','priority',1,
       'http', jsonb_build_object(
         'method','GET','host','$TARGET',
         'uri','/product?id=1%20UNION%20SELECT%20username,password%20FROM%20users--',
         'status',200,'user_agent','sqlmap/1.8',
         'content_type','text/html')))
" >/dev/null 2>&1

(cd "$REPO" && "$VENV/bin/python" - <<'PY'
from backend.db.session import SessionLocal
from backend.policy.analysis import queue_pending_analysis

with SessionLocal() as db:
    print(queue_pending_analysis(db))
    db.commit()
PY
) >/dev/null 2>&1

worker_json=$(cd "$REPO" && "$VENV/bin/python" -m backend.llm.worker --once --event-id "$EVENT_ID" 2>&1 | tail -n 1)

# The executor polls every 0.5s, so 'approved' can fly by.  Wait for any
# authorised-or-later state instead of assuming we will catch 'approved'.
observed=""
for _ in $(seq 1 60); do
  observed=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
  case "$observed" in
    validated|approved|active) break ;;
  esac
  sleep 0.2
done

verdict=$(q "select llm_verdict from analysis_requests where event_id='$EVENT_ID';")
llm_conf=$(q "select llm_confidence from analysis_requests where event_id='$EVENT_ID';")
event_conf=$(q "select event_confidence from analysis_requests where event_id='$EVENT_ID';")
model=$(q "select model from analysis_requests where event_id='$EVENT_ID';")
policy_id=$(q "select policy_id from policies where dedupe_key='$DEDUPE' limit 1;")

active_state=""
dataset_lookup=""
enforcement=""
blocked_curl=""
blocked_delta=""
control_curl=""
control_delta=""
revoke_http=""
final_state=""
restored_curl=""

if [[ "$observed" == "approved" || "$observed" == "active" ]]; then
  active_state=$observed
  if [[ "$active_state" != "active" ]]; then
    for _ in $(seq 1 40); do
      active_state=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
      [[ "$active_state" == "active" ]] && break
      sleep 0.2
    done
  fi
  dataset_lookup=$(suricatasc -c "dataset-lookup phase3_blocked ip 10.10.1.2" "$SOCK" 2>&1 | tr '\n' ' ')
  enforcement=$(q "select state from policy_enforcements where policy_id='$policy_id' order by created_at desc limit 1;")

  h0=$(hits); blocked_curl=$(code p3cli); sleep 2; h1=$(hits)
  control_curl=$(code p3lan); sleep 2; h2=$(hits)
  blocked_delta=$((h1 - h0)); control_delta=$((h2 - h1))

  revoke_http=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST \
    "http://127.0.0.1:${LAB_API_PORT:-8100}/api/v1/policies/${policy_id}/revoke" 2>/dev/null || true)
  for _ in $(seq 1 30); do
    final_state=$(q "select state from policies where dedupe_key='$DEDUPE' limit 1;")
    [[ "$final_state" == "revoked" ]] && break
    sleep 0.3
  done
  restored_curl=$(code p3cli)
fi

result=FAIL
if [[ "$verdict" == "malicious" ]] && \
   { [[ "$observed" == "approved" ]] || [[ "$observed" == "active" ]]; } && \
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

{
  echo "result=${result}"
  echo "provider=${LLM_PROVIDER} model=${model:-none} prompt=${LLM_PROMPT_VERSION}"
  echo "worker=${worker_json}"
  echo "verdict=${verdict:-none} llm_confidence=${llm_conf:-none} event_confidence=${event_conf:-none}"
  echo "observed_state=${observed:-none} active_state=${active_state:-none}"
  echo "enforcement_state=${enforcement:-none}"
  echo "dataset_lookup=${dataset_lookup:-none}"
  echo "blocked_curl=${blocked_curl:-refused-or-timeout} blocked_target_delta=${blocked_delta:-n/a}"
  echo "control_curl=${control_curl:-refused-or-timeout} control_target_delta=${control_delta:-n/a}"
  echo "revoke_http=${revoke_http:-n/a} final_state=${final_state:-none} restored_curl=${restored_curl:-n/a}"
  echo "=== policy ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select source,state,confidence,selector,created_by from policies where dedupe_key='$DEDUPE';"
  echo "=== verdict ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select llm_verdict,llm_confidence,event_confidence,model,prompt_version from analysis_requests where event_id='$EVENT_ID';"
  echo "=== target log tail ==="
  tail -n 5 "$TARGET_LOG" 2>/dev/null || true
} | tee "$EVID/real-closure-$(date +%Y%m%d-%H%M%S).txt"

[[ "$result" == "PASS" ]]
