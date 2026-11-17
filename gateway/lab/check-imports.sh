#!/usr/bin/env bash
set -euo pipefail
cd /mnt/d/Code_WorkSpace/llm-powered-firewall
export DATABASE_URL='postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase3'
export PYTHONPATH=.
/opt/phase3-venv/bin/python -m compileall -q backend gateway
/opt/phase3-venv/bin/python - <<'PY'
from backend.main import app
from backend.models.policy import Policy
from backend.realtime.collector import Collector
print("imports ok", len(app.routes))
PY
