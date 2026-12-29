#!/usr/bin/env sh
set -eu

PORT="${PORT:-${WEBSITES_PORT:-${UI_PORT:-8501}}}"

python - <<'PY'
from app.database import get_db
from app.services import ensure_demo_state, run_demo

db = get_db()
if not db.get_findings() or not db.get_reports():
    run_demo()

ensure_demo_state()
PY

exec python -m streamlit run ui.py \
  --server.address 0.0.0.0 \
  --server.port "${PORT}" \
  --server.headless true
