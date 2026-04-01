#!/usr/bin/env bash
# ============================================================
# CyberGuard — Cron Job Generator
# Generates crontab entries for scheduled per-client audits.
# Run: bash scripts/cron_setup.sh
# ============================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAUNCHER="${SCRIPT_DIR}/cyberguard.sh"
CLIENTS_DIR="${SCRIPT_DIR}/clients"

echo ""
echo "  CyberGuard — Cron Setup"
echo "  ═══════════════════════"
echo ""
echo "  Available clients:"
i=1
for dir in "${CLIENTS_DIR}"/*/; do
    name="$(basename "$dir")"
    if [[ -f "${dir}/client.json" ]]; then
        echo "    ${i}. ${name}"
        CLIENTS+=("$name")
        ((i++))
    fi
done
echo ""
echo "  Choose schedule for all clients:"
echo "    1. Daily at 2:00 AM"
echo "    2. Weekly (Sunday 1:00 AM)"
echo "    3. Monthly (1st of month, 3:00 AM)"
echo "    4. Custom cron expression"
echo ""
read -rp "  Select [1-4]: " SCHED

case "$SCHED" in
    1) CRON_TIME="0 2 * * *"   ;;
    2) CRON_TIME="0 1 * * 0"   ;;
    3) CRON_TIME="0 3 1 * *"   ;;
    4) read -rp "  Enter cron expression (e.g. '0 4 * * 1'): " CRON_TIME ;;
    *) echo "Invalid choice."; exit 1 ;;
esac

echo ""
echo "  Cron entries to add (copy into: crontab -e):"
echo "  ─────────────────────────────────────────────"
for client in "${CLIENTS[@]}"; do
    echo "  ${CRON_TIME}  bash ${LAUNCHER} --client ${client} >> ${SCRIPT_DIR}/logs/cron_${client}.log 2>&1"
done
echo "  ─────────────────────────────────────────────"
echo ""
read -rp "  Auto-install these to crontab? [y/N]: " CONFIRM

if [[ "${CONFIRM,,}" == "y" ]]; then
    # Backup current crontab
    crontab -l > /tmp/cg_crontab_backup 2>/dev/null || true

    # Add new entries
    (crontab -l 2>/dev/null; echo "# CyberGuard automated audits — added $(date)") | crontab -
    for client in "${CLIENTS[@]}"; do
        ENTRY="${CRON_TIME}  bash ${LAUNCHER} --client ${client} >> ${SCRIPT_DIR}/logs/cron_${client}.log 2>&1"
        (crontab -l 2>/dev/null; echo "$ENTRY") | crontab -
    done

    echo "  ✓ Cron jobs installed. View with: crontab -l"
else
    echo "  Skipped. Add manually with: crontab -e"
fi
echo ""
