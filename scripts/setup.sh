#!/usr/bin/env bash
# NetRecon setup: checks prerequisites, creates ./.venv, installs pinned deps.
# Does NOT use sudo or install system packages; it tells you what is missing.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }

command -v python3 >/dev/null || { red "python3 not found (need 3.10+)"; exit 1; }
python3 - <<'PY' || { red "Python 3.10+ required"; exit 1; }
import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)
PY
green "[ok] $(python3 --version)"

if command -v nmap >/dev/null; then
  green "[ok] $(nmap --version | head -1)"
else
  red "[!!] nmap not found. Install it first:"
  echo "     Debian/Ubuntu/Kali : sudo apt-get install nmap"
  echo "     macOS (Homebrew)   : brew install nmap"
  exit 1
fi

python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt
green "[ok] dependencies installed in .venv"

python netrecon.py --version
echo
green "Setup complete. Next:"
echo "  source .venv/bin/activate"
echo "  sudo \"\$(which python)\" netrecon.py -t 127.0.0.1 --depth quick   # authorised targets only"
