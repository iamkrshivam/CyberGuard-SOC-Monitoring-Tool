#!/usr/bin/env python3
"""
CyberGuard Framework - Results Parser, Scorer & Diff Engine
Converts raw findings into a scored, categorized audit result.
Diffs current scan vs previous to surface new/resolved issues.
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("cyberguard.parse_and_diff")


# ── Actionable advice templates ────────────────────────────────────────────────

ADVICE_MAP = {
    "CRITICAL": [
        "Engage your incident response process immediately.",
        "Isolate affected systems from the network where possible.",
        "Document all changes and notify relevant stakeholders.",
    ],
    "HIGH": [
        "Schedule remediation within the next 7 days.",
        "Assign a responsible owner for each finding.",
        "Verify remediation with a follow-up scan.",
    ],
    "MEDIUM": [
        "Address within the next 30 days during scheduled maintenance.",
        "Apply configuration hardening to reduce exposure.",
        "Review and update security policies accordingly.",
    ],
    "LOW": [
        "Review during next maintenance window.",
        "Apply best-practice hardening from CIS Benchmarks.",
        "Document any accepted risks with business justification.",
    ],
    "INFO": [
        "Log and monitor; no immediate action required.",
        "Incorporate into regular security reviews.",
    ]
}

SCORE_LABELS = {
    range(0,  41):  ("CRITICAL RISK",  "🔴"),
    range(41, 61):  ("HIGH RISK",      "🟠"),
    range(61, 76):  ("MEDIUM RISK",    "🟡"),
    range(76, 91):  ("LOW RISK",       "🟢"),
    range(91, 101): ("GOOD",           "✅"),
}


# ─────────────────────────────────────────────────────────────────────────────
# PARSER / SCORER
# ─────────────────────────────────────────────────────────────────────────────

def parse_results(findings: list[dict], config: dict) -> dict:
    """
    Convert a flat list of findings into a fully structured audit result:
    - Deduplicate findings
    - Count by severity
    - Compute hygiene score (0–100)
    - Attach actionable advice
    - Sort by severity
    """
    scoring = config.get("scoring", {})
    weights = {
        "CRITICAL": scoring.get("critical_weight", 25),
        "HIGH":     scoring.get("high_weight",     15),
        "MEDIUM":   scoring.get("medium_weight",    8),
        "LOW":      scoring.get("low_weight",        3),
        "INFO":     scoring.get("info_weight",       0),
    }
    base_score = scoring.get("base_score", 100)

    # ── Deduplicate by (title, severity) ─────────────────────────────────────
    seen       = set()
    deduped    = []
    for f in findings:
        key = (f.get("title", ""), f.get("severity", "INFO"))
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    # ── Count severities ──────────────────────────────────────────────────────
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in deduped:
        sev = f.get("severity", "INFO").upper()
        counts[sev] = counts.get(sev, 0) + 1

    # ── Compute score ─────────────────────────────────────────────────────────
    deductions = sum(counts[sev] * weights[sev] for sev in weights)
    score      = max(0, base_score - deductions)

    # ── Score label ───────────────────────────────────────────────────────────
    label, icon = "UNKNOWN", "❓"
    for r, (lbl, ico) in SCORE_LABELS.items():
        if score in r:
            label, icon = lbl, ico
            break

    # ── Sort findings ─────────────────────────────────────────────────────────
    ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(deduped, key=lambda f: ORDER.get(f.get("severity", "INFO"), 99))

    # ── Attach actionable advice ──────────────────────────────────────────────
    for f in sorted_findings:
        sev = f.get("severity", "INFO").upper()
        f.setdefault("action_items", ADVICE_MAP.get(sev, []))

    # ── Category breakdown ────────────────────────────────────────────────────
    categories = _build_categories(sorted_findings)

    return {
        "score":         score,
        "score_label":   label,
        "score_icon":    icon,
        "counts":        counts,
        "total_findings": len(sorted_findings),
        "findings":      sorted_findings,
        "categories":    categories,
        "scanned_at":    datetime.now().isoformat(),
        "weights_used":  weights,
    }


def _build_categories(findings: list[dict]) -> dict[str, list]:
    """Group findings by their source/category."""
    categories: dict[str, list] = {}
    for f in findings:
        cat = f.get("source", "other").upper()
        categories.setdefault(cat, []).append(f)
    return categories


# ─────────────────────────────────────────────────────────────────────────────
# DIFF ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def diff_with_previous(
    client_dir: Path,
    current: dict,
    timestamp: str
) -> dict:
    """
    Compare current scan results with the most recent previous scan.
    Returns: { new_findings, resolved_findings, score_delta }
    Saves current parsed results as JSON for future diffs.
    """
    scans_dir = client_dir / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)

    results_file = scans_dir / f"parsed_{timestamp}.json"
    diff_result  = {
        "new_findings":      [],
        "resolved_findings": [],
        "score_delta":       0,
        "previous_score":    None,
        "previous_scan":     None,
        "has_previous":      False
    }

    # ── Find most recent previous parsed result ───────────────────────────────
    previous_files = sorted(scans_dir.glob("parsed_*.json"), reverse=True)
    prev_data      = None

    for prev_file in previous_files:
        try:
            with open(prev_file) as f:
                prev_data = json.load(f)
            diff_result["previous_scan"]  = prev_file.name
            diff_result["has_previous"]   = True
            break
        except (json.JSONDecodeError, IOError):
            continue

    # ── Build finding sets for comparison ────────────────────────────────────
    current_titles  = {f["title"] for f in current["findings"]}

    if prev_data:
        prev_titles     = {f["title"] for f in prev_data.get("findings", [])}
        new_titles      = current_titles - prev_titles
        resolved_titles = prev_titles - current_titles

        diff_result["new_findings"] = [
            f for f in current["findings"] if f["title"] in new_titles
        ]
        diff_result["resolved_findings"] = [
            f for f in prev_data.get("findings", []) if f["title"] in resolved_titles
        ]
        diff_result["previous_score"] = prev_data.get("score")
        diff_result["score_delta"]    = current["score"] - prev_data.get("score", current["score"])

    # ── Persist current results ───────────────────────────────────────────────
    try:
        with open(results_file, "w") as f:
            json.dump({**current, "diff": diff_result}, f, indent=2, default=str)
        logger.info(f"Parsed results saved to {results_file}")
    except Exception as e:
        logger.warning(f"Could not save parsed results: {e}")

    return diff_result
