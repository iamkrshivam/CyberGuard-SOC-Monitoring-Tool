#!/usr/bin/env python3
"""
CyberGuard Framework - Shared Utilities
Provides: config loading, logging, color output, client listing, helpers.
"""

import os
import sys
import json
import logging
import logging.handlers
from datetime import datetime
from pathlib import Path
from typing import Optional


# ─────────────────────────────────────────────────────────────────────────────
# ANSI COLOR HELPERS
# ─────────────────────────────────────────────────────────────────────────────

class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    GREY    = "\033[90m"
    RESET   = "\033[0m"


def color(text: str, code: str) -> str:
    """Wrap text in ANSI color codes. Disabled if stdout is not a TTY."""
    if sys.stdout.isatty():
        return f"{code}{text}{Colors.RESET}"
    return text


def print_banner() -> None:
    """Print the CyberGuard ASCII banner."""
    os.system("clear" if os.name == "posix" else "cls")
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
  ╔══════════════════════════════════════════════════════════════╗
  ║                                                              ║
  ║    ██████╗██╗   ██╗██████╗ ███████╗██████╗  ██████╗        ║
  ║   ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔════╝        ║
  ║   ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝██║  ███╗       ║
  ║   ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██║   ██║       ║
  ║   ╚██████╗   ██║   ██████╔╝███████╗██║  ██║╚██████╔╝       ║
  ║    ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝        ║
  ║                                                              ║
  ║         Multi-Client Cybersecurity Audit Framework           ║
  ║                      Version 1.0.0                           ║
  ╚══════════════════════════════════════════════════════════════╝
{Colors.RESET}"""
    print(banner)


# ─────────────────────────────────────────────────────────────────────────────
# ENVIRONMENT & CONFIG
# ─────────────────────────────────────────────────────────────────────────────

def load_env(env_path: Path) -> None:
    """Manually parse and load a .env file into os.environ."""
    if not env_path.exists():
        # Try .env.example as fallback
        example = env_path.parent / ".env.example"
        if example.exists():
            env_path = example
        else:
            return

    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def load_config(config_path: str | Path, project_root: Path) -> dict:
    """Load and validate config.json. Resolves relative paths."""
    config_path = Path(config_path)
    if not config_path.exists():
        raise FileNotFoundError(f"config.json not found at {config_path}")

    with open(config_path) as f:
        config = json.load(f)

    # Inject project root for absolute path resolution elsewhere
    config["_project_root"] = str(project_root)

    # Resolve base_dir override from environment
    env_base = os.getenv("BASE_DIR", "").strip()
    if env_base:
        config["framework"]["base_dir"] = env_base

    return config


def get_project_root(config: dict) -> Path:
    return Path(config.get("_project_root", "."))


def get_clients_dir(config: dict) -> Path:
    root = get_project_root(config)
    return root / config["framework"]["clients_dir"]


def get_templates_dir(config: dict) -> Path:
    root = get_project_root(config)
    return root / config["framework"]["templates_dir"]


def get_logs_dir(config: dict) -> Path:
    root = get_project_root(config)
    return root / config["framework"]["logs_dir"]


# ─────────────────────────────────────────────────────────────────────────────
# LOGGING
# ─────────────────────────────────────────────────────────────────────────────

def setup_logging(config: dict, level: str = "INFO") -> None:
    """Configure root logger with rotating file handler + console handler."""
    logs_dir = get_logs_dir(config)
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / f"cyberguard_{datetime.now().strftime('%Y%m')}.log"

    numeric_level = getattr(logging, level.upper(), logging.INFO)

    fmt = logging.Formatter(
        fmt="%(asctime)s [%(levelname)-8s] %(name)s — %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # Rotating file handler (10 MB × 5 files)
    fh = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    fh.setFormatter(fmt)
    fh.setLevel(numeric_level)

    # Console handler (WARNING+ to avoid cluttering menu output)
    ch = logging.StreamHandler(sys.stderr)
    ch.setFormatter(fmt)
    ch.setLevel(logging.WARNING)

    root_logger = logging.getLogger("cyberguard")
    root_logger.setLevel(numeric_level)
    root_logger.addHandler(fh)
    root_logger.addHandler(ch)
    root_logger.propagate = False


def get_client_logger(client_name: str, config: dict) -> logging.Logger:
    """Create a per-client rotating file logger."""
    clients_dir = get_clients_dir(config)
    log_dir = clients_dir / client_name / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{client_name}_{datetime.now().strftime('%Y%m')}.log"

    logger = logging.getLogger(f"cyberguard.client.{client_name}")
    if not logger.handlers:
        fh = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)-8s] %(message)s", "%Y-%m-%d %H:%M:%S"
        ))
        logger.addHandler(fh)
    logger.setLevel(logging.DEBUG)
    return logger


# ─────────────────────────────────────────────────────────────────────────────
# CLIENT HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def list_clients(config: dict) -> list[dict]:
    """Return list of all registered clients with their metadata."""
    clients_dir = get_clients_dir(config)
    clients_dir.mkdir(parents=True, exist_ok=True)
    clients = []

    for item in sorted(clients_dir.iterdir()):
        if not item.is_dir():
            continue
        meta_file = item / "client.json"
        if not meta_file.exists():
            continue
        try:
            with open(meta_file) as f:
                data = json.load(f)
            clients.append(data)
        except (json.JSONDecodeError, IOError):
            continue

    return clients


def get_client(name: str, config: dict) -> Optional[dict]:
    """Return a single client's data by name, or None."""
    clients_dir = get_clients_dir(config)
    meta_file = clients_dir / name / "client.json"
    if not meta_file.exists():
        return None
    with open(meta_file) as f:
        return json.load(f)


def confirm_action(prompt: str) -> bool:
    """Ask user to confirm a destructive action."""
    response = input(color(f"\n{prompt} [yes/no]: ", Colors.YELLOW)).strip().lower()
    return response in ("yes", "y")


# ─────────────────────────────────────────────────────────────────────────────
# SEVERITY HELPERS
# ─────────────────────────────────────────────────────────────────────────────

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": Colors.RED,
    "HIGH":     Colors.RED,
    "MEDIUM":   Colors.YELLOW,
    "LOW":      Colors.CYAN,
    "INFO":     Colors.GREY,
}


def severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(severity.upper(), Colors.RESET)


def sort_findings(findings: list[dict]) -> list[dict]:
    """Sort findings by severity (CRITICAL first)."""
    return sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.get(f.get("severity", "INFO"), 99)
    )


def findings_by_severity(findings: list[dict]) -> dict[str, list]:
    """Group findings into a dict keyed by severity level."""
    grouped = {s: [] for s in SEVERITY_ORDER}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        grouped.setdefault(sev, []).append(f)
    return grouped


# ─────────────────────────────────────────────────────────────────────────────
# MISC
# ─────────────────────────────────────────────────────────────────────────────

def sanitize_name(name: str) -> str:
    """Convert a string to a safe directory/file name."""
    import re
    name = name.strip().lower()
    name = re.sub(r"[^\w\-]", "_", name)
    name = re.sub(r"_+", "_", name)
    return name.strip("_")


def format_bytes(size: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def current_timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def iso_now() -> str:
    return datetime.now().isoformat()
