#!/usr/bin/env python3
"""
CyberGuard Framework - Google Sheets Dashboard Updater
Optionally pushes audit results to a Google Sheet for
a live multi-client dashboard. Requires google-auth + gspread.
"""

import logging
import os
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("cyberguard.sheets_update")


def update_google_sheet(
    client_name: str,
    meta: dict,
    parsed: dict,
    config: dict
) -> bool:
    """
    Update a Google Sheets dashboard row for this client.
    Silently skips if GOOGLE_SHEETS_ENABLED is not 'true' in .env.
    """
    if os.getenv("GOOGLE_SHEETS_ENABLED", "false").lower() != "true":
        return False  # Feature not enabled

    try:
        import gspread
        from google.oauth2.service_account import Credentials
    except ImportError:
        logger.debug("gspread/google-auth not installed. Skipping Sheets update.")
        return False

    sheet_id       = os.getenv("GOOGLE_SHEETS_ID", "")
    sa_json        = os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON",
                               "credentials/google_service_account.json")
    sa_path        = Path(config["_project_root"]) / sa_json

    if not sheet_id or not sa_path.exists():
        logger.warning("Google Sheets: missing SHEET_ID or service account JSON.")
        return False

    scopes = [
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/drive",
    ]

    try:
        creds  = Credentials.from_service_account_file(str(sa_path), scopes=scopes)
        gc     = gspread.authorize(creds)
        sh     = gc.open_by_key(sheet_id)

        # Get or create the "Audit Dashboard" worksheet
        try:
            ws = sh.worksheet("Audit Dashboard")
        except gspread.WorksheetNotFound:
            ws = sh.add_worksheet("Audit Dashboard", rows=500, cols=12)
            ws.append_row([
                "Client ID", "Company", "Last Scan", "Score", "Rating",
                "Critical", "High", "Medium", "Low", "Info",
                "Total Findings", "Tier"
            ])

        counts = parsed["counts"]
        row = [
            client_name,
            meta.get("company", client_name),
            datetime.now().strftime("%Y-%m-%d %H:%M"),
            parsed["score"],
            parsed["score_label"],
            counts.get("CRITICAL", 0),
            counts.get("HIGH",     0),
            counts.get("MEDIUM",   0),
            counts.get("LOW",      0),
            counts.get("INFO",     0),
            parsed["total_findings"],
            meta.get("tier", "professional"),
        ]

        # Find and update existing row, or append new one
        try:
            cell = ws.find(client_name, in_column=1)
            ws.update(f"A{cell.row}:L{cell.row}", [row])
            logger.info(f"Google Sheet row updated for '{client_name}'")
        except gspread.exceptions.CellNotFound:
            ws.append_row(row)
            logger.info(f"Google Sheet row appended for '{client_name}'")

        return True

    except Exception as e:
        logger.warning(f"Google Sheets update failed: {e}")
        return False
