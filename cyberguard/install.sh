#!/usr/bin/env bash
# ============================================================
# CyberGuard Framework — Ubuntu 22.04 Installer
# Run as: sudo bash install.sh
# ============================================================

set -euo pipefail
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

log()  { echo -e "${CYAN}[INSTALL]${NC} $*"; }
ok()   { echo -e "${GREEN}[  OK  ]${NC} $*"; }
warn() { echo -e "${YELLOW}[ WARN ]${NC} $*"; }
err()  { echo -e "${RED}[ ERR  ]${NC} $*"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log "CyberGuard Framework Installer"
log "Target directory: ${SCRIPT_DIR}"
echo ""

# ── Check root ────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    err "This installer must be run as root. Use: sudo bash install.sh"
fi

# ── System update ─────────────────────────────────────────────
log "Updating package lists..."
apt-get update -qq
ok "Package lists updated"

# ── System dependencies ───────────────────────────────────────
log "Installing system dependencies..."
apt-get install -y -qq \
    python3 \
    python3-pip \
    python3-venv \
    nmap \
    wkhtmltopdf \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libcairo2 \
    libgdk-pixbuf2.0-0 \
    fonts-liberation \
    curl \
    git
ok "System packages installed"

# ── Python virtual environment ────────────────────────────────
log "Creating Python virtual environment at ${SCRIPT_DIR}/venv ..."
python3 -m venv "${SCRIPT_DIR}/venv"
ok "Virtual environment created"

# ── Python packages ───────────────────────────────────────────
log "Installing Python packages..."
"${SCRIPT_DIR}/venv/bin/pip" install --quiet --upgrade pip
"${SCRIPT_DIR}/venv/bin/pip" install --quiet -r "${SCRIPT_DIR}/requirements.txt"
ok "Python packages installed"

# ── .env setup ───────────────────────────────────────────────
if [[ ! -f "${SCRIPT_DIR}/.env" ]]; then
    cp "${SCRIPT_DIR}/.env.example" "${SCRIPT_DIR}/.env"
    warn ".env created from .env.example — EDIT IT NOW with your SMTP credentials!"
else
    ok ".env already exists"
fi

# ── Directory permissions ─────────────────────────────────────
log "Setting up directories and permissions..."
mkdir -p "${SCRIPT_DIR}"/{clients,reports,scans,logs,templates,credentials}
chmod 700 "${SCRIPT_DIR}/.env"
chmod 700 "${SCRIPT_DIR}/credentials"
ok "Directories ready"

# ── Executable permissions ────────────────────────────────────
chmod +x "${SCRIPT_DIR}/scripts/"*.py
chmod +x "${SCRIPT_DIR}/cyberguard.sh"
ok "Scripts are executable"

# ── Quick nmap test ───────────────────────────────────────────
log "Testing nmap installation..."
if nmap --version &>/dev/null; then
    NMAP_VER=$(nmap --version | head -1)
    ok "nmap: ${NMAP_VER}"
else
    warn "nmap test failed — verify manually with: nmap --version"
fi

# ── Done ──────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║   CyberGuard installed successfully! 🔒    ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════╝${NC}"
echo ""
echo "  Next steps:"
echo "  1. Edit .env with your SMTP credentials:"
echo "     nano ${SCRIPT_DIR}/.env"
echo ""
echo "  2. Launch the CLI:"
echo "     bash ${SCRIPT_DIR}/cyberguard.sh"
echo ""
echo "  Or directly:"
echo "     ${SCRIPT_DIR}/venv/bin/python3 ${SCRIPT_DIR}/scripts/menu.py"
echo ""
