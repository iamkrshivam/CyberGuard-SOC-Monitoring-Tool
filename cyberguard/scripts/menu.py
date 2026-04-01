#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           CyberGuard Audit Framework - Main CLI Menu          ║
║                   Production-Ready v1.0.0                     ║
╚══════════════════════════════════════════════════════════════╝

Entry point for the CyberGuard multi-client security audit platform.
Run this script to launch the interactive CLI dashboard.

Usage:
    python3 scripts/menu.py
    python3 scripts/menu.py --client <client_name>  # non-interactive mode
"""

import os
import sys
import json
import argparse
import logging
from datetime import datetime
from pathlib import Path

# ── Resolve project root regardless of where script is called from ──────────
SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

# ── Import internal modules ───────────────────────────────────────────────────
from utils import (
    load_config, load_env, setup_logging, get_clients_dir,
    list_clients, color, Colors, print_banner, confirm_action
)
from setup_client import add_client, delete_client
from nmap_scan import run_nmap_scan
from ssl_checker import run_ssl_check
from parse_and_diff import parse_results, diff_with_previous
from generate_report import generate_pdf_report
from send_report import send_report_email
from notify import send_notifications
from sheets_update import update_google_sheet


# ── Module-level logger ───────────────────────────────────────────────────────
logger = logging.getLogger("cyberguard.menu")


# ─────────────────────────────────────────────────────────────────────────────
# DISPLAY HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def display_clients_table(clients: list) -> None:
    """Render a formatted table of all registered clients."""
    if not clients:
        print(color("\n  ⚠  No clients registered yet. Add a client first.\n", Colors.YELLOW))
        return

    col1, col2, col3, col4, col5 = 20, 22, 14, 12, 10
    header = (
        f"  {'#':<4}"
        f"{'Client Name':<{col1}}"
        f"{'Company':<{col2}}"
        f"{'Last Scan':<{col3}}"
        f"{'Score':<{col4}}"
        f"{'Status':<{col5}}"
    )
    separator = "  " + "─" * (col1 + col2 + col3 + col4 + col5 + 4)

    print(color(separator, Colors.CYAN))
    print(color(header, Colors.BOLD))
    print(color(separator, Colors.CYAN))

    for idx, client in enumerate(clients, 1):
        meta = client.get("meta", {})
        score = meta.get("score")
        last_scan = meta.get("last_scan", "Never")
        if last_scan and last_scan != "Never":
            try:
                last_scan = datetime.fromisoformat(last_scan).strftime("%Y-%m-%d %H:%M")
            except ValueError:
                pass

        # Color-code score
        if score is None:
            score_str = color("N/A", Colors.GREY)
        elif score >= 91:
            score_str = color(f"{score}/100 ✓", Colors.GREEN)
        elif score >= 76:
            score_str = color(f"{score}/100", Colors.YELLOW)
        elif score >= 61:
            score_str = color(f"{score}/100", Colors.YELLOW)
        else:
            score_str = color(f"{score}/100 !", Colors.RED)

        # Color-code payment status
        payment = meta.get("payment_status", "unknown")
        if payment == "active":
            status_str = color("● Active", Colors.GREEN)
        elif payment == "suspended":
            status_str = color("● Suspended", Colors.RED)
        else:
            status_str = color("● Pending", Colors.YELLOW)

        print(
            f"  {idx:<4}"
            f"{client['name']:<{col1}}"
            f"{meta.get('company', 'N/A'):<{col2}}"
            f"{last_scan:<{col3}}"
            f"{score_str:<{col4}}"
            f"{status_str}"
        )

    print(color(separator, Colors.CYAN))
    print(f"  Total clients: {color(str(len(clients)), Colors.BOLD)}\n")


def select_client_interactive(clients: list) -> dict | None:
    """Prompt user to select a client by number."""
    if not clients:
        print(color("\n  No clients available.\n", Colors.YELLOW))
        return None

    display_clients_table(clients)
    while True:
        try:
            choice = input(color("  Enter client number (or 0 to cancel): ", Colors.CYAN)).strip()
            if choice == "0":
                return None
            idx = int(choice) - 1
            if 0 <= idx < len(clients):
                return clients[idx]
            print(color(f"  ✗ Invalid selection. Choose 1–{len(clients)}.", Colors.RED))
        except (ValueError, KeyboardInterrupt):
            return None


# ─────────────────────────────────────────────────────────────────────────────
# AUDIT RUNNER
# ─────────────────────────────────────────────────────────────────────────────

def run_audit(client: dict, config: dict) -> bool:
    """
    Full audit pipeline for a single client:
      1. Nmap port/service scan
      2. SSL/TLS certificate check
      3. Parse results + diff with previous scan
      4. Generate PDF report
      5. Send email report
      6. Send WhatsApp/email notifications for CRITICAL/HIGH
      7. Update Google Sheet (if enabled)
    """
    client_name = client["name"]
    meta = client.get("meta", {})
    targets = meta.get("targets", [])

    if not targets:
        print(color(f"\n  ✗ No targets configured for '{client_name}'.", Colors.RED))
        logger.error(f"No targets for client '{client_name}'")
        return False

    # Check payment status
    if meta.get("payment_status") == "suspended":
        print(color(f"\n  ✗ Client '{client_name}' is SUSPENDED. Update payment status first.\n", Colors.RED))
        return False

    clients_dir = get_clients_dir(config)
    client_dir = clients_dir / client_name
    scan_dir = client_dir / "scans"
    report_dir = client_dir / "reports"
    log_dir = client_dir / "logs"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    print(color(f"\n  ┌─────────────────────────────────────────────┐", Colors.CYAN))
    print(color(f"  │  Starting Audit: {client_name:<28}│", Colors.CYAN))
    print(color(f"  │  Targets: {', '.join(targets):<34}│", Colors.CYAN))
    print(color(f"  │  Time: {timestamp:<37}│", Colors.CYAN))
    print(color(f"  └─────────────────────────────────────────────┘\n", Colors.CYAN))

    all_findings = []

    # ── Step 1: Nmap ──────────────────────────────────────────────────────────
    print(color("  [1/6] Running Nmap port & service scan...", Colors.BOLD))
    nmap_findings = []
    for target in targets:
        try:
            findings = run_nmap_scan(target, scan_dir, timestamp, config)
            nmap_findings.extend(findings)
            print(color(f"       ✓ Nmap complete for {target} — {len(findings)} findings", Colors.GREEN))
        except Exception as e:
            print(color(f"       ✗ Nmap failed for {target}: {e}", Colors.RED))
            logger.error(f"Nmap error for {client_name}/{target}: {e}", exc_info=True)
    all_findings.extend(nmap_findings)

    # ── Step 2: SSL/TLS ───────────────────────────────────────────────────────
    print(color("  [2/6] Checking SSL/TLS certificates...", Colors.BOLD))
    ssl_findings = []
    for target in targets:
        try:
            findings = run_ssl_check(target, scan_dir, timestamp, config)
            ssl_findings.extend(findings)
            print(color(f"       ✓ SSL check complete for {target} — {len(findings)} findings", Colors.GREEN))
        except Exception as e:
            print(color(f"       ✗ SSL check failed for {target}: {e}", Colors.RED))
            logger.error(f"SSL error for {client_name}/{target}: {e}", exc_info=True)
    all_findings.extend(ssl_findings)

    # ── Step 3: Parse + Diff ──────────────────────────────────────────────────
    print(color("  [3/6] Parsing results and comparing with previous scan...", Colors.BOLD))
    try:
        parsed = parse_results(all_findings, config)
        diff = diff_with_previous(client_dir, parsed, timestamp)
        print(color(f"       ✓ Score: {parsed['score']}/100  |  "
                    f"Critical: {parsed['counts']['CRITICAL']}  "
                    f"High: {parsed['counts']['HIGH']}  "
                    f"Medium: {parsed['counts']['MEDIUM']}", Colors.GREEN))
    except Exception as e:
        print(color(f"       ✗ Parse error: {e}", Colors.RED))
        logger.error(f"Parse error for {client_name}: {e}", exc_info=True)
        return False

    # ── Step 4: Generate PDF Report ───────────────────────────────────────────
    print(color("  [4/6] Generating PDF report...", Colors.BOLD))
    report_path = None
    try:
        report_path = generate_pdf_report(
            client_name=client_name,
            meta=meta,
            parsed=parsed,
            diff=diff,
            report_dir=report_dir,
            timestamp=timestamp,
            config=config
        )
        print(color(f"       ✓ Report saved: {report_path}", Colors.GREEN))
    except Exception as e:
        print(color(f"       ✗ Report generation failed: {e}", Colors.RED))
        logger.error(f"Report error for {client_name}: {e}", exc_info=True)

    # ── Step 5: Send Report via Email ─────────────────────────────────────────
    print(color("  [5/6] Sending report via email...", Colors.BOLD))
    if report_path and meta.get("contact_email"):
        try:
            send_report_email(
                recipient_email=meta["contact_email"],
                recipient_name=meta.get("contact_name", "Security Team"),
                client_name=client_name,
                report_path=report_path,
                parsed=parsed,
                config=config
            )
            print(color(f"       ✓ Report emailed to {meta['contact_email']}", Colors.GREEN))
        except Exception as e:
            print(color(f"       ✗ Email failed: {e}", Colors.RED))
            logger.error(f"Email error for {client_name}: {e}", exc_info=True)
    else:
        print(color("       ⚠ Skipped (no email configured or report missing)", Colors.YELLOW))

    # ── Step 6: Notifications for CRITICAL/HIGH ───────────────────────────────
    print(color("  [6/6] Sending priority notifications...", Colors.BOLD))
    try:
        notif_count = send_notifications(client_name, meta, parsed, config)
        if notif_count > 0:
            print(color(f"       ✓ {notif_count} notification(s) sent", Colors.GREEN))
        else:
            print(color("       ✓ No CRITICAL/HIGH alerts — no notifications sent", Colors.GREEN))
    except Exception as e:
        print(color(f"       ✗ Notification error: {e}", Colors.RED))
        logger.error(f"Notification error for {client_name}: {e}", exc_info=True)

    # ── Update metadata ───────────────────────────────────────────────────────
    try:
        meta_path = client_dir / "client.json"
        meta["last_scan"] = datetime.now().isoformat()
        meta["score"] = parsed["score"]
        meta["scan_count"] = meta.get("scan_count", 0) + 1
        with open(meta_path, "w") as f:
            json.dump({"name": client_name, "meta": meta}, f, indent=2)
    except Exception as e:
        logger.warning(f"Could not update client metadata: {e}")

    # ── Optional: Google Sheets Update ───────────────────────────────────────
    try:
        update_google_sheet(client_name, meta, parsed, config)
    except Exception:
        pass  # Non-critical — silently skip

    print(color(f"\n  ✅  Audit complete for '{client_name}'", Colors.GREEN))
    print(color(f"  📊  Cyber Hygiene Score: {parsed['score']}/100", Colors.BOLD))
    if report_path:
        print(color(f"  📄  Report: {report_path}", Colors.CYAN))
    print()
    return True


# ─────────────────────────────────────────────────────────────────────────────
# MAIN MENU LOOP
# ─────────────────────────────────────────────────────────────────────────────

def main_menu(config: dict) -> None:
    """Interactive main menu loop."""
    while True:
        print_banner()
        clients = list_clients(config)

        print(color("  MAIN MENU\n", Colors.BOLD))
        print(f"  {color('1', Colors.CYAN)}  Add new client")
        print(f"  {color('2', Colors.CYAN)}  Delete client")
        print(f"  {color('3', Colors.CYAN)}  List all clients")
        print(f"  {color('4', Colors.CYAN)}  Run audit for a client")
        print(f"  {color('5', Colors.CYAN)}  View last report (open in browser)")
        print(f"  {color('6', Colors.CYAN)}  Update client payment status")
        print(f"  {color('0', Colors.RED)}   Exit\n")

        choice = input(color("  Select option: ", Colors.BOLD)).strip()

        # ── Option 1: Add client ──────────────────────────────────────────────
        if choice == "1":
            print(color("\n  ── ADD NEW CLIENT ──────────────────────────────\n", Colors.CYAN))
            try:
                new_client = add_client(config)
                if new_client:
                    print(color(f"\n  ✓ Client '{new_client}' added successfully!\n", Colors.GREEN))
            except Exception as e:
                print(color(f"\n  ✗ Error adding client: {e}\n", Colors.RED))
                logger.error(f"Add client error: {e}", exc_info=True)
            input(color("  Press Enter to continue...", Colors.GREY))

        # ── Option 2: Delete client ───────────────────────────────────────────
        elif choice == "2":
            print(color("\n  ── DELETE CLIENT ────────────────────────────────\n", Colors.CYAN))
            client = select_client_interactive(clients)
            if client:
                if confirm_action(f"  ⚠  Permanently delete '{client['name']}' and ALL data?"):
                    try:
                        delete_client(client["name"], config)
                        print(color(f"\n  ✓ Client '{client['name']}' deleted.\n", Colors.GREEN))
                    except Exception as e:
                        print(color(f"\n  ✗ Error: {e}\n", Colors.RED))
            input(color("  Press Enter to continue...", Colors.GREY))

        # ── Option 3: List clients ────────────────────────────────────────────
        elif choice == "3":
            print(color("\n  ── CLIENT ROSTER ────────────────────────────────\n", Colors.CYAN))
            display_clients_table(clients)
            input(color("  Press Enter to continue...", Colors.GREY))

        # ── Option 4: Run audit ───────────────────────────────────────────────
        elif choice == "4":
            print(color("\n  ── SELECT CLIENT FOR AUDIT ──────────────────────\n", Colors.CYAN))
            client = select_client_interactive(clients)
            if client:
                run_audit(client, config)
            input(color("  Press Enter to continue...", Colors.GREY))

        # ── Option 5: View last report ────────────────────────────────────────
        elif choice == "5":
            print(color("\n  ── VIEW LAST REPORT ─────────────────────────────\n", Colors.CYAN))
            client = select_client_interactive(clients)
            if client:
                clients_dir = get_clients_dir(config)
                report_dir = clients_dir / client["name"] / "reports"
                reports = sorted(report_dir.glob("*.pdf"), reverse=True)
                if reports:
                    print(color(f"\n  Latest report: {reports[0]}", Colors.GREEN))
                    print(color(f"  Run: xdg-open '{reports[0]}' or download via SFTP\n", Colors.CYAN))
                else:
                    print(color("\n  No reports found. Run an audit first.\n", Colors.YELLOW))
            input(color("  Press Enter to continue...", Colors.GREY))

        # ── Option 6: Update payment status ──────────────────────────────────
        elif choice == "6":
            print(color("\n  ── UPDATE PAYMENT STATUS ────────────────────────\n", Colors.CYAN))
            client = select_client_interactive(clients)
            if client:
                print(f"\n  Current status: {client['meta'].get('payment_status', 'unknown')}")
                print("  1. active\n  2. suspended\n  3. pending")
                status_choice = input(color("  Select new status: ", Colors.CYAN)).strip()
                status_map = {"1": "active", "2": "suspended", "3": "pending"}
                new_status = status_map.get(status_choice)
                if new_status:
                    clients_dir = get_clients_dir(config)
                    meta_path = clients_dir / client["name"] / "client.json"
                    client["meta"]["payment_status"] = new_status
                    with open(meta_path, "w") as f:
                        json.dump(client, f, indent=2)
                    print(color(f"\n  ✓ Status updated to '{new_status}'\n", Colors.GREEN))
                else:
                    print(color("\n  Invalid choice.\n", Colors.RED))
            input(color("  Press Enter to continue...", Colors.GREY))

        # ── Option 0: Exit ────────────────────────────────────────────────────
        elif choice == "0":
            print(color("\n  Goodbye. Stay secure. 🔒\n", Colors.CYAN))
            sys.exit(0)

        else:
            print(color("\n  ✗ Invalid option. Choose 0–6.\n", Colors.RED))


# ─────────────────────────────────────────────────────────────────────────────
# ENTRYPOINT
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="CyberGuard Audit Framework CLI")
    parser.add_argument("--client", help="Run audit for a specific client (non-interactive)")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.json"),
                        help="Path to config.json")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    # Load environment and config
    load_env(PROJECT_ROOT / ".env")
    config = load_config(args.config, PROJECT_ROOT)
    log_level = "DEBUG" if args.debug else os.getenv("LOG_LEVEL", "INFO")
    setup_logging(config, log_level)

    logger.info("CyberGuard framework started")

    # Non-interactive mode: audit a specific client directly
    if args.client:
        clients = list_clients(config)
        match = next((c for c in clients if c["name"] == args.client), None)
        if not match:
            print(color(f"\n  ✗ Client '{args.client}' not found.\n", Colors.RED))
            sys.exit(1)
        success = run_audit(match, config)
        sys.exit(0 if success else 1)

    # Interactive menu
    try:
        main_menu(config)
    except KeyboardInterrupt:
        print(color("\n\n  Interrupted. Goodbye. 🔒\n", Colors.CYAN))
        sys.exit(0)


if __name__ == "__main__":
    main()
