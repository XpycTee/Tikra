#!/bin/sh
set -eu

python - <<'PY'
import tempfile

from tikra.core.config import Settings


settings = Settings.from_environment()

try:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile(dir=settings.data_dir):
        pass
except OSError as exc:
    raise SystemExit(
        f"Cannot use TIKRA_DATA_DIR '{settings.data_dir}': {exc}"
    ) from exc
PY

exec uvicorn tikra.main:app \
    --host "${TIKRA_LISTEN_HOST:-::}" \
    --port "${TIKRA_LISTEN_PORT:-8000}" \
    --no-access-log \
    "$@"
