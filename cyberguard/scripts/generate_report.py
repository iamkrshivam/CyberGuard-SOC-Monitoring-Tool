#!/usr/bin/env python3
"""
CyberGuard Framework - PDF Report Generator
Renders the HTML template with scan data and converts to PDF
using WeasyPrint (preferred) or pdfkit/wkhtmltopdf as fallback.
"""

import logging
import os
import shutil
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("cyberguard.generate_report")

# ── Timeline mapping ──────────────────────────────────────────────────────────
TIMELINE = {
    "CRITICAL": "Immediate",
    "HIGH":     "≤ 7 days",
    "MEDIUM":   "≤ 30 days",
    "LOW":      "≤ 90 days",
    "INFO":     "Next review",
}

BADGE_CLASS = {
    "CRITICAL": "badge-critical",
    "HIGH":     "badge-high",
    "MEDIUM":   "badge-medium",
    "LOW":      "badge-low",
    "INFO":     "badge-info",
}

SCORE_COLOR = {
    range(0,  41):  "score-critical",
    range(41, 61):  "score-high",
    range(61, 76):  "score-medium",
    range(76, 91):  "score-low",
    range(91, 101): "score-good",
}


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRYPOINT
# ─────────────────────────────────────────────────────────────────────────────

def generate_pdf_report(
    client_name: str,
    meta: dict,
    parsed: dict,
    diff: dict,
    report_dir: Path,
    timestamp: str,
    config: dict
) -> Path:
    """
    Build an HTML report from template + data, then convert to PDF.
    Returns the path to the saved PDF file.
    """
    report_dir.mkdir(parents=True, exist_ok=True)
    templates_dir = Path(config["_project_root"]) / config["framework"]["templates_dir"]
    report_config = config.get("report", {})

    # ── Load template ─────────────────────────────────────────────────────────
    template_path = templates_dir / "report_template.html"
    if not template_path.exists():
        raise FileNotFoundError(f"Report template not found: {template_path}")

    with open(template_path) as f:
        template = f.read()

    # ── Build template variables ──────────────────────────────────────────────
    score       = parsed["score"]
    score_class = _score_color_class(score)
    scan_dt     = datetime.fromisoformat(parsed["scanned_at"])
    scan_date   = scan_dt.strftime("%B %d, %Y at %H:%M UTC")

    variables = {
        "client_company":    meta.get("company", client_name),
        "contact_name":      meta.get("contact_name", "Security Team"),
        "score":             str(score),
        "score_label":       parsed["score_label"],
        "score_icon":        parsed["score_icon"],
        "score_color_class": score_class,
        "scan_date":         scan_date,
        "targets_count":     str(len(meta.get("targets", []))),
        "targets_list":      ", ".join(meta.get("targets", ["N/A"])),
        "total_findings":    str(parsed["total_findings"]),
        "count_critical":    str(parsed["counts"]["CRITICAL"]),
        "count_high":        str(parsed["counts"]["HIGH"]),
        "count_medium":      str(parsed["counts"]["MEDIUM"]),
        "count_low":         str(parsed["counts"]["LOW"]),
        "company_name":      report_config.get("company_name", "CyberGuard Security"),
        "footer_text":       report_config.get("footer_text", "Confidential"),
        "exec_summary_html": _build_exec_summary(parsed, meta),
        "diff_section_html": _build_diff_section(diff),
        "findings_html":     _build_findings_html(parsed["findings"]),
        "remediation_rows_html": _build_remediation_table(parsed["findings"]),
    }

    # ── Render template ───────────────────────────────────────────────────────
    html_content = template
    for key, value in variables.items():
        html_content = html_content.replace("{{" + key + "}}", value)

    # ── Save HTML ─────────────────────────────────────────────────────────────
    html_path = report_dir / f"report_{timestamp}.html"
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    # ── Convert to PDF ────────────────────────────────────────────────────────
    pdf_path = report_dir / f"report_{timestamp}.pdf"
    _html_to_pdf(html_path, pdf_path)

    logger.info(f"Report generated: {pdf_path}")
    return pdf_path


# ─────────────────────────────────────────────────────────────────────────────
# HTML BUILDERS
# ─────────────────────────────────────────────────────────────────────────────

def _build_exec_summary(parsed: dict, meta: dict) -> str:
    """Generate the executive summary paragraph(s)."""
    score  = parsed["score"]
    counts = parsed["counts"]
    c      = counts["CRITICAL"]
    h      = counts["HIGH"]
    m      = counts["MEDIUM"]
    company = meta.get("company", "the organization")

    risk_para = (
        f"<p>This security audit of <strong>{company}</strong> identified "
        f"<strong>{parsed['total_findings']} findings</strong> across all scanned targets, "
        f"resulting in a Cyber Hygiene Score of <strong>{score}/100</strong> "
        f"(<strong>{parsed['score_label']}</strong>).</p>"
    )

    if c > 0:
        urgency = (
            f"<p><strong style='color:#c9184a;'>⚠ Immediate action required.</strong> "
            f"There {'is' if c == 1 else 'are'} <strong>{c} CRITICAL</strong> "
            f"finding{'s' if c != 1 else ''} that present an immediate risk of compromise, "
            f"data breach, or service disruption.</p>"
        )
    elif h > 0:
        urgency = (
            f"<p><strong style='color:#e76f00;'>Action recommended within 7 days.</strong> "
            f"There {'is' if h == 1 else 'are'} <strong>{h} HIGH</strong> "
            f"finding{'s' if h != 1 else ''} requiring prompt remediation.</p>"
        )
    else:
        urgency = (
            f"<p><strong style='color:#0a7a57;'>No critical or high severity issues detected.</strong> "
            f"Focus on addressing the {m} MEDIUM finding(s) during scheduled maintenance.</p>"
        )

    return risk_para + urgency


def _build_diff_section(diff: dict) -> str:
    """Build the comparison vs previous scan section."""
    if not diff.get("has_previous"):
        return (
            '<div style="background:#f3f4f6;border-radius:8px;padding:14px 18px;'
            'font-size:0.82rem;color:#6b7a8d;margin-top:16px;">'
            '📈 <strong>First scan for this client.</strong> Future reports will show changes vs this baseline.'
            '</div>'
        )

    delta     = diff.get("score_delta", 0)
    prev_score = diff.get("previous_score", "N/A")
    new_count = len(diff.get("new_findings", []))
    res_count = len(diff.get("resolved_findings", []))

    delta_class = "delta-pos" if delta > 0 else ("delta-neg" if delta < 0 else "delta-neu")
    delta_sign  = "+" if delta > 0 else ""
    delta_icon  = "↑" if delta > 0 else ("↓" if delta < 0 else "→")

    new_items = "".join(
        f'<div class="diff-item">'
        f'<span class="severity-badge badge-{f["severity"].lower()}">{f["severity"]}</span> '
        f'{f["title"]}</div>'
        for f in diff.get("new_findings", [])[:5]
    ) or '<div class="diff-empty">No new findings</div>'

    res_items = "".join(
        f'<div class="diff-item">'
        f'<span class="severity-badge badge-{f["severity"].lower()}">{f["severity"]}</span> '
        f'{f["title"]}</div>'
        for f in diff.get("resolved_findings", [])[:5]
    ) or '<div class="diff-empty">No resolved findings</div>'

    return f"""
    <div style="margin-top:20px;">
      <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;">
        <strong style="font-size:0.9rem;">Comparison vs Previous Scan</strong>
        <span class="score-delta {delta_class}">{delta_icon} {delta_sign}{delta} pts (was {prev_score}/100)</span>
        <span style="font-size:0.8rem;color:#6b7a8d;">+{new_count} new · {res_count} resolved</span>
      </div>
      <div class="diff-section">
        <div class="diff-card diff-new">
          <h4>🆕 New Findings ({new_count})</h4>
          {new_items}
        </div>
        <div class="diff-card diff-resolved">
          <h4>✅ Resolved ({res_count})</h4>
          {res_items}
        </div>
      </div>
    </div>"""


def _build_findings_html(findings: list[dict]) -> str:
    """Build the full findings detail HTML."""
    if not findings:
        return '<p style="color:#6b7a8d;font-style:italic;">No findings identified.</p>'

    sections = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        sections.setdefault(sev, []).append(f)

    html_parts = []

    for sev, items in sections.items():
        if not items:
            continue

        badge = f'<span class="severity-badge badge-{sev.lower()}">{sev}</span>'
        html_parts.append(
            f'<div class="findings-section">'
            f'<h3>{badge} {sev} — {len(items)} Finding{"s" if len(items) != 1 else ""}</h3>'
        )

        for idx, f in enumerate(items, 1):
            badge_small = f'<span class="severity-badge badge-{sev.lower()}">{sev}</span>'
            source_tag  = f'<span class="finding-source">{f.get("source","").upper()}</span>'
            rec         = f.get("recommendation", "")

            html_parts.append(f"""
            <div class="finding-item">
              <div class="finding-header">
                <div class="finding-title">{idx}. {f.get('title','Untitled')}</div>
                <div style="display:flex;gap:8px;align-items:center;">{badge_small}{source_tag}</div>
              </div>
              <div class="finding-body">
                <div class="desc">{f.get('description','')}</div>
                <div class="rec">
                  <div class="rec-label">💡 Recommendation</div>
                  <p>{rec}</p>
                </div>
              </div>
            </div>""")

        html_parts.append('</div>')

    return "".join(html_parts)


def _build_remediation_table(findings: list[dict]) -> str:
    """Build the prioritized remediation table rows."""
    # Filter out INFO; show only actionable items
    actionable = [f for f in findings if f.get("severity", "INFO") != "INFO"]
    rows = []
    for idx, f in enumerate(actionable[:30], 1):  # cap at 30 rows for readability
        sev      = f.get("severity", "LOW").upper()
        badge    = f'<span class="severity-badge badge-{sev.lower()}">{sev}</span>'
        timeline = TIMELINE.get(sev, "TBD")
        title    = f.get("title", "")[:60]
        rec      = f.get("recommendation", "")[:120]

        rows.append(
            f"<tr><td>{idx}</td><td>{title}</td><td>{badge}</td>"
            f"<td>{timeline}</td><td>{rec}</td></tr>"
        )

    return "".join(rows) if rows else (
        '<tr><td colspan="5" style="text-align:center;color:#6b7a8d;font-style:italic;">'
        'No actionable findings — system is well-hardened.</td></tr>'
    )


# ─────────────────────────────────────────────────────────────────────────────
# PDF CONVERSION
# ─────────────────────────────────────────────────────────────────────────────

def _html_to_pdf(html_path: Path, pdf_path: Path) -> None:
    """Convert HTML to PDF using WeasyPrint, pdfkit, or chromium as fallback."""

    # ── Try WeasyPrint ────────────────────────────────────────────────────────
    try:
        from weasyprint import HTML as WP_HTML
        WP_HTML(filename=str(html_path)).write_pdf(str(pdf_path))
        logger.info(f"PDF generated via WeasyPrint: {pdf_path}")
        return
    except ImportError:
        logger.debug("WeasyPrint not available, trying pdfkit...")
    except Exception as e:
        logger.warning(f"WeasyPrint error: {e}, trying pdfkit...")

    # ── Try pdfkit / wkhtmltopdf ──────────────────────────────────────────────
    try:
        import pdfkit
        options = {
            "page-size":     "A4",
            "margin-top":    "15mm",
            "margin-bottom": "15mm",
            "margin-left":   "12mm",
            "margin-right":  "12mm",
            "encoding":      "UTF-8",
            "quiet":         "",
        }
        pdfkit.from_file(str(html_path), str(pdf_path), options=options)
        logger.info(f"PDF generated via pdfkit: {pdf_path}")
        return
    except ImportError:
        logger.debug("pdfkit not available, trying chromium...")
    except Exception as e:
        logger.warning(f"pdfkit error: {e}, trying chromium...")

    # ── Try Chromium headless ─────────────────────────────────────────────────
    import subprocess
    for chromium_bin in ("chromium-browser", "chromium", "google-chrome", "google-chrome-stable"):
        if shutil.which(chromium_bin):
            try:
                subprocess.run([
                    chromium_bin,
                    "--headless", "--disable-gpu", "--no-sandbox",
                    f"--print-to-pdf={pdf_path}",
                    str(html_path)
                ], check=True, capture_output=True, timeout=60)
                logger.info(f"PDF generated via {chromium_bin}: {pdf_path}")
                return
            except subprocess.CalledProcessError as e:
                logger.warning(f"{chromium_bin} error: {e}")
                continue

    # ── Fallback: copy HTML as-is and warn ────────────────────────────────────
    shutil.copy(html_path, pdf_path.with_suffix(".html"))
    logger.warning(
        "No PDF converter available. Saved HTML report instead. "
        "Install WeasyPrint: pip install weasyprint"
    )
    # Create a stub PDF with instructions
    _create_stub_pdf(pdf_path)


def _create_stub_pdf(pdf_path: Path) -> None:
    """Create a minimal PDF stub when no converter is available."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas as rl_canvas
        c = rl_canvas.Canvas(str(pdf_path), pagesize=A4)
        c.setFont("Helvetica-Bold", 16)
        c.drawString(72, 750, "CyberGuard Security Report")
        c.setFont("Helvetica", 12)
        c.drawString(72, 720, "PDF generation requires WeasyPrint or wkhtmltopdf.")
        c.drawString(72, 700, "Install: pip install weasyprint")
        c.drawString(72, 680, "Or: sudo apt install wkhtmltopdf")
        c.drawString(72, 660, f"HTML report available at: {pdf_path.with_suffix('.html')}")
        c.save()
    except ImportError:
        pass  # reportlab not available either; HTML report is the fallback


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _score_color_class(score: int) -> str:
    for r, cls in SCORE_COLOR.items():
        if score in r:
            return cls
    return "score-good"
