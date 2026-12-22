#!/bin/sh
# Convenience launcher: ./run.sh
cd "$(dirname "$0")" || exit 1
if [ -x .venv/bin/python ]; then
  exec .venv/bin/python -m updata
fi
exec python3 -m updata