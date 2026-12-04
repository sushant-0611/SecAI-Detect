#!/usr/bin/env sh
set -e
cd "$(dirname "$0")"

if [ ! -x "backend/venv/bin/python" ]; then
  echo "[1/2] First run: creating Python environment..."
  python3 -m venv backend/venv
  echo "[2/2] Installing dependencies..."
  backend/venv/bin/python -m pip install --upgrade pip
  backend/venv/bin/python -m pip install -r backend/requirements.txt
fi

exec backend/venv/bin/python backend/run.py
