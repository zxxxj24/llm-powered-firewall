#!/bin/sh
set -eu

echo "[entrypoint] applying database migrations..."
attempt=1
max_attempts="${MIGRATION_MAX_ATTEMPTS:-30}"
until alembic -c /app/backend/alembic.ini upgrade head; do
  if [ "$attempt" -ge "$max_attempts" ]; then
    echo "[entrypoint] migration failed after ${attempt} attempts" >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  echo "[entrypoint] migration attempt failed; retrying (${attempt}/${max_attempts})..."
  sleep 2
done

echo "[entrypoint] starting API..."
exec uvicorn backend.main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --proxy-headers \
  --forwarded-allow-ips='*'
