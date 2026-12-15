#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
if ! "$PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
  echo "Necesitás Python 3.10 o superior: https://www.python.org/downloads/" >&2
  exit 1
fi
if [ ! -x .venv/bin/python ]; then
  echo "Preparando el programa por primera vez."
  "$PY" -m venv .venv || { rm -rf .venv; echo "No se pudo crear el entorno. En Debian o Ubuntu instalá python3-venv." >&2; exit 1; }
fi
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
[ -f .env ] || { cp .env.example .env; chmod 600 .env; echo "Se creó el archivo .env con la configuración."; }
exec .venv/bin/python -m soc_ia "$@"
