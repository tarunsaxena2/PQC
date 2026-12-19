#!/bin/sh
# Start the API. PQC_SEED=1 (the compose default) first creates the demo account and one finished scan.
set -e
if [ "${PQC_SEED:-0}" = "1" ]; then
  python -m backend.seed
fi
exec uvicorn backend.main:app --host 0.0.0.0 --port 8000
