#!/usr/bin/env bash
set -euo pipefail
REPO=/mnt/d/Code_WorkSpace/llm-powered-firewall
DB=llm_firewall_phase3
"$REPO/gateway/lab/stop-control.sh" >/dev/null 2>&1 || true
"$REPO/gateway/lab/stop-services.sh" >/dev/null 2>&1 || true
su - postgres -c "dropdb --if-exists --force $DB" >/dev/null 2>&1 || true
su - postgres -c "createdb -O firewall $DB"
cd "$REPO"
DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/$DB" \
  /opt/phase3-venv/bin/alembic -c backend/alembic.ini upgrade head
