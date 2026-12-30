#!/bin/sh
set -e

echo "[render] Running Alembic migrations..."
alembic upgrade head

echo "[render] Starting Celery worker in background..."
celery -A workers.celery_app worker --loglevel=info --concurrency=2 -Q default,scans,enrich,reports,alerts,notify,schedule &

echo "[render] Starting FastAPI on port ${PORT:-10000}..."
exec uvicorn main:app --host 0.0.0.0 --port "${PORT:-10000}"
