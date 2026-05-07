#!/usr/bin/env bash
# run.sh — start Nmap+ on Linux / macOS

set -e

echo ""
echo "  ◈  NMAP+ — Intelligent Reconnaissance Framework"
echo "  ─────────────────────────────────────────────────"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
  echo "  [ERROR] Python 3 is not installed."
  exit 1
fi

# Check nmap
if ! command -v nmap &>/dev/null; then
  echo "  [WARN] nmap not found in PATH."
  echo "         Install: sudo apt install nmap  (Debian/Ubuntu)"
  echo "                  brew install nmap       (macOS)"
  echo ""
fi

# Virtual environment
if [ ! -d ".venv" ]; then
  echo "  [*] Creating virtual environment…"
  python3 -m venv .venv
fi

source .venv/bin/activate

echo "  [*] Installing dependencies…"
pip install -q -r requirements.txt

echo ""
echo "  [✓] Starting server → http://127.0.0.1:5000"
echo ""

python3 app.py
