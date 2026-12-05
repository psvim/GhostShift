#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
#  GhostShift v2.0 – Installer
#  Usage: sudo bash install.sh
# ──────────────────────────────────────────────────────────────────
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="/usr/local/bin/ghostshift"
PY="ghostshift.py"

# ── Root check ────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "  [✘] Run as root:  sudo bash install.sh"
    exit 1
fi

# ── Python check ─────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    echo "  [✘] python3 not found. Install it first."
    exit 1
fi

PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}{sys.version_info.minor}')")
if [[ $PY_VER -lt 310 ]]; then
    echo "  [✘] Python 3.10+ required (found $(python3 --version))."
    exit 1
fi

# ── Optional dep checks ───────────────────────────────────────────
echo "  [→] Checking dependencies..."

if ! python3 -c "import requests" 2>/dev/null; then
    echo "  [⚠] requests missing – IP lookup + Tor disabled until installed."
    echo "      Fix: pip install requests"
fi

if ! python3 -c "from cryptography.fernet import Fernet" 2>/dev/null; then
    echo "  [i] cryptography not installed – encrypted backup unavailable (optional)."
    echo "      Fix: pip install cryptography"
fi

if ! python3 -c "from crontab import CronTab" 2>/dev/null; then
    echo "  [i] python-crontab not installed – cron uses raw fallback (optional)."
    echo "      Fix: pip install python-crontab"
fi

# ── Install ───────────────────────────────────────────────────────
echo "  [→] Installing GhostShift v2.0..."
cp "$SCRIPT_DIR/$PY" "$DEST"
chmod +x "$DEST"
sed -i '1s|.*|#!/usr/bin/env python3|' "$DEST"

# ── Bash completion (optional) ────────────────────────────────────
COMP_DIR="/etc/bash_completion.d"
if [[ -d "$COMP_DIR" ]]; then
    python3 "$DEST" --install-completion 2>/dev/null && \
        echo "  [✔] Bash completion installed." || true
fi

echo ""
echo "  [✔] Installed:  $DEST"
echo "  [✔] Run:        sudo ghostshift"
echo ""
echo "  Quick start:"
echo "    sudo ghostshift --status"
echo "    sudo ghostshift --mac-spoof"
echo "    sudo ghostshift --ip-rotate --interval 30"
echo "    sudo ghostshift --set-doh"
