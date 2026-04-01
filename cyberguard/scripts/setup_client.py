#!/usr/bin/env python3
"""
CyberGuard Framework - Client Setup & Management
Handles: add_client(), delete_client(), and client directory scaffolding.
"""

import json
import shutil
import logging
from datetime import datetime
from pathlib import Path

from utils import (
    get_clients_dir, sanitize_name, color, Colors,
    confirm_action, iso_now, get_project_root
)

logger = logging.getLogger("cyberguard.setup_client")


# ─────────────────────────────────────────────────────────────────────────────
# CLIENT DIRECTORY SCAFFOLD
# ─────────────────────────────────────────────────────────────────────────────

CLIENT_SUBDIRS = ["scans", "reports", "logs"]


def scaffold_client_dir(client_dir: Path) -> None:
    """Create the standard subdirectories for a new client."""
    client_dir.mkdir(parents=True, exist_ok=True)
    for subdir in CLIENT_SUBDIRS:
        (client_dir / subdir).mkdir(parents=True, exist_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
# ADD CLIENT
# ─────────────────────────────────────────────────────────────────────────────

def add_client(config: dict) -> str | None:
    """
    Interactively collect client information and create the client directory
    structure with a client.json metadata file.

    Returns the sanitized client name on success, or None on cancellation.
    """
    clients_dir = get_clients_dir(config)

    print(color("  Fill in client details (press Enter to skip optional fields)\n", Colors.GREY))

    # ── Required: client/company name ─────────────────────────────────────────
    while True:
        raw_name = input(color("  Company / Client Name *: ", Colors.CYAN)).strip()
        if raw_name:
            break
        print(color("  ✗ Name is required.", Colors.RED))

    client_name = sanitize_name(raw_name)

    # Check for duplicates
    client_dir = clients_dir / client_name
    if client_dir.exists():
        print(color(f"\n  ✗ A client named '{client_name}' already exists.", Colors.RED))
        return None

    # ── Required: at least one target ────────────────────────────────────────
    print(color("  Target(s): IP addresses or hostnames to scan.", Colors.GREY))
    print(color("  Enter one per line. Empty line to finish.", Colors.GREY))
    targets = []
    while True:
        t = input(color("    Target: ", Colors.CYAN)).strip()
        if not t:
            if targets:
                break
            print(color("  ✗ At least one target is required.", Colors.RED))
        else:
            targets.append(t)

    # ── Optional fields ───────────────────────────────────────────────────────
    contact_email = input(color("  Contact Email (for report delivery): ", Colors.CYAN)).strip()
    contact_name  = input(color("  Contact Name: ", Colors.CYAN)).strip() or "Security Team"
    contact_phone = input(color("  Contact Phone (WhatsApp, with country code): ", Colors.CYAN)).strip()
    tier          = input(color("  Service Tier [basic/professional/enterprise]: ", Colors.CYAN)).strip() or "professional"
    notes         = input(color("  Internal Notes (optional): ", Colors.CYAN)).strip()

    # ── Validate tier ─────────────────────────────────────────────────────────
    valid_tiers = {"basic", "professional", "enterprise"}
    if tier.lower() not in valid_tiers:
        tier = "professional"

    # ── Build client metadata ─────────────────────────────────────────────────
    client_data = {
        "name": client_name,
        "meta": {
            "company": raw_name,
            "contact_email": contact_email,
            "contact_name": contact_name,
            "contact_phone": contact_phone,
            "targets": targets,
            "tier": tier.lower(),
            "payment_status": "active",
            "notes": notes,
            "score": None,
            "last_scan": None,
            "scan_count": 0,
            "created_at": iso_now(),
            "updated_at": iso_now()
        }
    }

    # ── Confirm before creating ───────────────────────────────────────────────
    print(color("\n  ── Summary ────────────────────────────────────────", Colors.CYAN))
    print(f"  Client ID   : {color(client_name, Colors.BOLD)}")
    print(f"  Company     : {raw_name}")
    print(f"  Targets     : {', '.join(targets)}")
    print(f"  Email       : {contact_email or '(none)'}")
    print(f"  Tier        : {tier}")
    print(color("  ──────────────────────────────────────────────────\n", Colors.CYAN))

    if not confirm_action("  Create this client?"):
        print(color("\n  ✗ Cancelled.\n", Colors.YELLOW))
        return None

    # ── Write to disk ─────────────────────────────────────────────────────────
    scaffold_client_dir(client_dir)

    meta_path = client_dir / "client.json"
    with open(meta_path, "w") as f:
        json.dump(client_data, f, indent=2)

    # Write a human-readable README inside the client folder
    _write_client_readme(client_dir, client_data)

    logger.info(f"Client '{client_name}' created at {client_dir}")
    return client_name


# ─────────────────────────────────────────────────────────────────────────────
# DELETE CLIENT
# ─────────────────────────────────────────────────────────────────────────────

def delete_client(client_name: str, config: dict) -> bool:
    """
    Permanently remove a client directory and all associated data.
    Creates a backup archive before deletion.
    """
    clients_dir = get_clients_dir(config)
    client_dir = clients_dir / client_name

    if not client_dir.exists():
        raise FileNotFoundError(f"Client directory not found: {client_dir}")

    # Archive before deleting (in case of accidental deletion)
    backup_dir = get_project_root(config) / "logs" / "deleted_clients"
    backup_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    archive_name = backup_dir / f"{client_name}_{timestamp}"

    try:
        shutil.make_archive(str(archive_name), "zip", str(clients_dir), client_name)
        logger.info(f"Client '{client_name}' archived to {archive_name}.zip")
    except Exception as e:
        logger.warning(f"Could not archive client before deletion: {e}")

    # Delete
    shutil.rmtree(client_dir)
    logger.info(f"Client '{client_name}' deleted from {client_dir}")
    return True


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _write_client_readme(client_dir: Path, data: dict) -> None:
    """Write a quick-reference README inside the client folder."""
    meta = data["meta"]
    content = f"""# Client: {meta['company']}

- **ID**: `{data['name']}`
- **Tier**: {meta['tier']}
- **Created**: {meta['created_at']}
- **Contact**: {meta['contact_name']} <{meta['contact_email']}>
- **Targets**: {', '.join(meta['targets'])}

## Folder Structure

```
{data['name']}/
├── client.json      ← metadata (edit carefully)
├── scans/           ← raw scan output (JSON, XML, txt)
├── reports/         ← generated PDF reports
└── logs/            ← per-client audit logs
```

## Notes

{meta.get('notes', 'None')}
"""
    with open(client_dir / "README.md", "w") as f:
        f.write(content)
