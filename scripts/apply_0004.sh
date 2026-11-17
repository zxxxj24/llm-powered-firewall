#!/usr/bin/env bash
set -euo pipefail
cd /mnt/d/Code_WorkSpace/llm-powered-firewall
for db in llm_firewall_phase3 llm_firewall_phase1; do
  echo "=== $db ==="
  DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/$db" \
    /opt/phase3-venv/bin/alembic -c backend/alembic.ini upgrade head
done
