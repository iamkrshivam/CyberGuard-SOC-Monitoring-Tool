#!/usr/bin/env bash
# ============================================================
# CyberGuard Framework — Launcher
# Usage:
#   bash cyberguard.sh              → interactive menu
#   bash cyberguard.sh --client acme_corp  → direct audit
#   bash cyberguard.sh --help
# ============================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Activate virtual environment if it exists
if [[ -f "${SCRIPT_DIR}/venv/bin/activate" ]]; then
    source "${SCRIPT_DIR}/venv/bin/activate"
fi

# Launch the CLI menu
exec python3 "${SCRIPT_DIR}/scripts/menu.py" "$@"
