#!/usr/bin/env python3
"""
CyberGuard Framework - Report Email Delivery
Sends the PDF audit report to the client contact via SMTP.
Supports Gmail App Passwords, SMTP relay, SendGrid, etc.
"""

import logging
import os
import smtplib
import ssl
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

logger = logging.getLogger("cyberguard.send_report")


# ─────────────────────────────────────────────────────────────────────────────
# EMAIL BODY TEMPLATE
# ─────────────────────────────────────────────────────────────────────────────

EMAIL_BODY_HTML = """\
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"/></head>
<body style="font-family:'Segoe UI',Arial,sans-serif;background:#f4f6f9;margin:0;padding:20px;">
<div style="max-width:580px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 2px 20px rgba(0,0,0,0.08);">
  <!-- Header -->
  <div style="background:linear-gradient(135deg,#0d1b2a,#1b263b);padding:32px;text-align:center;">
    <div style="font-size:1.6rem;font-weight:800;color:#00d4ff;letter-spacing:-1px;">
      Cyber<span style="color:#fff;">Guard</span>
    </div>
    <div style="color:#8ecae6;font-size:0.75rem;letter-spacing:3px;text-transform:uppercase;margin-top:4px;">
      Security Audit Platform
    </div>
  </div>

  <!-- Body -->
  <div style="padding:32px;">
    <p style="color:#1a1a2e;font-size:1rem;">Hello {contact_name},</p>

    <p style="color:#374151;margin:16px 0;">
      Your <strong>CyberGuard Security Audit Report</strong> for
      <strong>{client_company}</strong> is ready. Please find the PDF report attached.
    </p>

    <!-- Score Box -->
    <div style="background:{score_bg};border-radius:10px;padding:20px;text-align:center;margin:24px 0;">
      <div style="font-size:0.75rem;color:{score_fg};letter-spacing:2px;text-transform:uppercase;">
        Cyber Hygiene Score
      </div>
      <div style="font-size:3rem;font-weight:900;color:{score_fg};line-height:1.2;">
        {score}/100
      </div>
      <div style="font-size:0.95rem;font-weight:700;color:{score_fg};">
        {score_label} {score_icon}
      </div>
    </div>

    <!-- Findings Summary -->
    <table style="width:100%;border-collapse:collapse;margin:0 0 24px;">
      <tr>
        <td style="text-align:center;padding:12px;background:#fff0f3;border-radius:8px 0 0 8px;">
          <div style="font-size:1.6rem;font-weight:800;color:#c9184a;">{count_critical}</div>
          <div style="font-size:0.7rem;color:#c9184a;font-weight:700;text-transform:uppercase;">Critical</div>
        </td>
        <td style="text-align:center;padding:12px;background:#fff4e5;">
          <div style="font-size:1.6rem;font-weight:800;color:#e76f00;">{count_high}</div>
          <div style="font-size:0.7rem;color:#e76f00;font-weight:700;text-transform:uppercase;">High</div>
        </td>
        <td style="text-align:center;padding:12px;background:#fffbe6;">
          <div style="font-size:1.6rem;font-weight:800;color:#d4a017;">{count_medium}</div>
          <div style="font-size:0.7rem;color:#d4a017;font-weight:700;text-transform:uppercase;">Medium</div>
        </td>
        <td style="text-align:center;padding:12px;background:#f0fff8;border-radius:0 8px 8px 0;">
          <div style="font-size:1.6rem;font-weight:800;color:#0a7a57;">{count_low}</div>
          <div style="font-size:0.7rem;color:#0a7a57;font-weight:700;text-transform:uppercase;">Low</div>
        </td>
      </tr>
    </table>

    {urgent_block}

    <p style="color:#374151;font-size:0.875rem;">
      The full report with detailed findings and remediation recommendations is attached as a PDF.
      Please review it with your technical team and reach out if you have any questions.
    </p>

    <p style="margin-top:24px;color:#374151;font-size:0.875rem;">
      Best regards,<br/>
      <strong>{sender_name}</strong><br/>
      CyberGuard Security
    </p>
  </div>

  <!-- Footer -->
  <div style="background:#f8faff;padding:16px;text-align:center;border-top:1px solid #e8edf5;">
    <p style="font-size:0.7rem;color:#9ca3af;margin:0;">
      ⚠ CONFIDENTIAL: This report contains sensitive security information.
      Do not forward to unauthorized parties.
    </p>
  </div>
</div>
</body>
</html>
"""

URGENT_BLOCK = """\
<div style="background:#fff0f3;border-left:4px solid #c9184a;border-radius:0 8px 8px 0;
            padding:14px 16px;margin-bottom:20px;">
  <div style="font-weight:700;color:#c9184a;font-size:0.85rem;margin-bottom:4px;">
    ⚠ Immediate Action Required
  </div>
  <div style="color:#374151;font-size:0.82rem;">
    {count_critical} CRITICAL finding(s) require immediate attention.
    These represent an active risk of compromise or data breach.
  </div>
</div>
"""


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRYPOINT
# ─────────────────────────────────────────────────────────────────────────────

def send_report_email(
    recipient_email: str,
    recipient_name: str,
    client_name: str,
    report_path: Path,
    parsed: dict,
    config: dict
) -> bool:
    """
    Send the PDF report to the client contact via SMTP.
    Reads SMTP credentials from environment variables.
    Returns True on success, False on failure.
    """
    # ── Validate prerequisites ────────────────────────────────────────────────
    if not config.get("notifications", {}).get("email_enabled", True):
        logger.info("Email delivery disabled in config.")
        return False

    smtp_host = os.getenv("SMTP_HOST", "")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    smtp_user = os.getenv("SMTP_USER", "")
    smtp_pass = os.getenv("SMTP_PASSWORD", "")
    from_addr = os.getenv("EMAIL_FROM", smtp_user)
    from_name = os.getenv("EMAIL_FROM_NAME", "CyberGuard Security")

    if not all([smtp_host, smtp_user, smtp_pass, recipient_email]):
        logger.warning("Email skipped: SMTP credentials not configured in .env")
        return False

    if not report_path.exists():
        logger.warning(f"Email skipped: report file not found at {report_path}")
        return False

    # ── Build message ─────────────────────────────────────────────────────────
    counts = parsed["counts"]
    score  = parsed["score"]

    score_styles = {
        range(0,  41):  ("#fff0f3", "#c9184a"),
        range(41, 61):  ("#fff4e5", "#e76f00"),
        range(61, 76):  ("#fffbe6", "#d4a017"),
        range(76, 91):  ("#f0fff8", "#0a7a57"),
        range(91, 101): ("#f0f8ff", "#2563eb"),
    }
    score_bg, score_fg = "#f3f4f6", "#374151"
    for r, (bg, fg) in score_styles.items():
        if score in r:
            score_bg, score_fg = bg, fg
            break

    urgent_block = ""
    if counts.get("CRITICAL", 0) > 0:
        urgent_block = URGENT_BLOCK.format(count_critical=counts["CRITICAL"])

    body_html = EMAIL_BODY_HTML.format(
        contact_name=recipient_name,
        client_company=config.get("report", {}).get("company_name", "your organization"),
        score=score,
        score_label=parsed["score_label"],
        score_icon=parsed["score_icon"],
        score_bg=score_bg,
        score_fg=score_fg,
        count_critical=counts.get("CRITICAL", 0),
        count_high=counts.get("HIGH", 0),
        count_medium=counts.get("MEDIUM", 0),
        count_low=counts.get("LOW", 0),
        urgent_block=urgent_block,
        sender_name=from_name,
    )

    scan_date = parsed.get("scanned_at", "")[:10]
    subject   = f"CyberGuard Audit Report — {client_name} ({scan_date}) | Score: {score}/100"

    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"]    = f"{from_name} <{from_addr}>"
    msg["To"]      = f"{recipient_name} <{recipient_email}>"

    # Attach HTML body
    msg.attach(MIMEText(body_html, "html"))

    # Attach PDF
    with open(report_path, "rb") as f:
        part = MIMEBase("application", "octet-stream")
        part.set_payload(f.read())
    encoders.encode_base64(part)
    part.add_header(
        "Content-Disposition",
        f'attachment; filename="{report_path.name}"'
    )
    msg.attach(part)

    # ── Send ───────────────────────────────────────────────────────────────────
    ctx = ssl.create_default_context()
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, [recipient_email], msg.as_string())
        logger.info(f"Report emailed to {recipient_email} for client '{client_name}'")
        return True

    except smtplib.SMTPAuthenticationError:
        logger.error("SMTP authentication failed. Check SMTP_USER and SMTP_PASSWORD in .env")
    except smtplib.SMTPException as e:
        logger.error(f"SMTP error: {e}")
    except OSError as e:
        logger.error(f"Network error sending email: {e}")

    return False
