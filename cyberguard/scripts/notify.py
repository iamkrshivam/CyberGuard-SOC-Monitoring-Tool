#!/usr/bin/env python3
"""
CyberGuard Framework - Priority Notifications
Sends WhatsApp Business API messages and/or email alerts
for CRITICAL and HIGH severity findings.
"""

import json
import logging
import os
import smtplib
import ssl
import urllib.request
import urllib.error
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

logger = logging.getLogger("cyberguard.notify")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRYPOINT
# ─────────────────────────────────────────────────────────────────────────────

def send_notifications(
    client_name: str,
    meta: dict,
    parsed: dict,
    config: dict
) -> int:
    """
    Send priority notifications for CRITICAL/HIGH findings.
    Returns the total number of notifications sent.
    """
    notif_config     = config.get("notifications", {})
    alert_severities = notif_config.get("send_on_severities", ["CRITICAL", "HIGH"])
    counts           = parsed["counts"]

    # Check if there's anything to notify about
    alert_count = sum(counts.get(s, 0) for s in alert_severities)
    if alert_count == 0:
        logger.info(f"No {'/'.join(alert_severities)} findings for '{client_name}' — no notifications")
        return 0

    sent = 0

    # ── WhatsApp notification ────────────────────────────────────────────────
    if notif_config.get("whatsapp_enabled") and os.getenv("WHATSAPP_ENABLED", "false").lower() == "true":
        phone = meta.get("contact_phone", "")
        if phone:
            success = _send_whatsapp(
                phone=phone,
                client_name=client_name,
                parsed=parsed,
                alert_severities=alert_severities
            )
            if success:
                sent += 1
        else:
            logger.info(f"WhatsApp skipped for '{client_name}' — no phone number configured")

    # ── Email alert notification ─────────────────────────────────────────────
    if notif_config.get("email_enabled", True):
        email = meta.get("contact_email", "")
        if email:
            success = _send_alert_email(
                recipient_email=email,
                recipient_name=meta.get("contact_name", "Security Team"),
                client_name=client_name,
                parsed=parsed,
                alert_severities=alert_severities
            )
            if success:
                sent += 1
        else:
            logger.info(f"Alert email skipped for '{client_name}' — no email configured")

    return sent


# ─────────────────────────────────────────────────────────────────────────────
# WHATSAPP BUSINESS API
# ─────────────────────────────────────────────────────────────────────────────

def _send_whatsapp(
    phone: str,
    client_name: str,
    parsed: dict,
    alert_severities: list
) -> bool:
    """Send a WhatsApp message via the WhatsApp Business Cloud API."""
    api_url   = os.getenv("WHATSAPP_API_URL", "https://graph.facebook.com/v18.0/me/messages")
    api_token = os.getenv("WHATSAPP_API_TOKEN", "")
    from_num  = os.getenv("WHATSAPP_FROM_NUMBER", "")

    if not api_token:
        logger.warning("WhatsApp API token not configured")
        return False

    counts = parsed["counts"]
    score  = parsed["score"]

    # Build concise alert message
    lines = [
        f"🔒 *CyberGuard Security Alert*",
        f"",
        f"*Client:* {client_name}",
        f"*Score:* {score}/100 — {parsed['score_label']} {parsed['score_icon']}",
        f"",
        f"*Priority Findings:*",
    ]
    for sev in alert_severities:
        if counts.get(sev, 0) > 0:
            icon = "🔴" if sev == "CRITICAL" else "🟠"
            lines.append(f"{icon} {sev}: {counts[sev]} finding(s)")

    lines += [
        f"",
        f"Please check your email for the full audit report.",
        f"_This is an automated alert from CyberGuard._"
    ]
    message = "\n".join(lines)

    payload = {
        "messaging_product": "whatsapp",
        "to": phone.replace("+", "").replace(" ", ""),
        "type": "text",
        "text": {"body": message}
    }

    try:
        req = urllib.request.Request(
            api_url,
            data=json.dumps(payload).encode(),
            headers={
                "Authorization": f"Bearer {api_token}",
                "Content-Type":  "application/json",
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read())
            logger.info(f"WhatsApp sent to {phone} for '{client_name}': {result}")
            return True

    except urllib.error.HTTPError as e:
        body = e.read().decode()
        logger.error(f"WhatsApp API HTTP error: {e.code} — {body}")
    except Exception as e:
        logger.error(f"WhatsApp error: {e}")

    return False


# ─────────────────────────────────────────────────────────────────────────────
# ALERT EMAIL
# ─────────────────────────────────────────────────────────────────────────────

ALERT_EMAIL_HTML = """\
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"/></head>
<body style="font-family:'Segoe UI',Arial,sans-serif;background:#f4f6f9;margin:0;padding:20px;">
<div style="max-width:500px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;
            box-shadow:0 2px 20px rgba(0,0,0,0.08);">
  <div style="background:#c9184a;padding:20px 28px;text-align:center;">
    <div style="font-size:1.4rem;font-weight:800;color:#fff;">⚠ Security Alert</div>
    <div style="color:rgba(255,255,255,0.8);font-size:0.8rem;margin-top:4px;">
      CyberGuard Priority Notification
    </div>
  </div>
  <div style="padding:28px;">
    <p style="color:#1a1a2e;">Hello {contact_name},</p>
    <p style="color:#374151;margin:14px 0;">
      A security audit for <strong>{client_name}</strong> has detected
      <strong>{alert_count} priority finding(s)</strong> requiring your attention.
    </p>

    <div style="background:#fff0f3;border-radius:8px;padding:16px;margin:20px 0;">
      <div style="font-weight:700;color:#c9184a;margin-bottom:10px;">Priority Findings</div>
      {findings_rows}
    </div>

    <div style="background:#f8faff;border-radius:8px;padding:14px;margin:16px 0;">
      <div style="font-size:0.8rem;color:#374151;">
        <strong>Hygiene Score:</strong> {score}/100 &nbsp;|&nbsp;
        <strong>Status:</strong> {score_label} {score_icon}
      </div>
    </div>

    <p style="color:#374151;font-size:0.875rem;">
      The full report has been sent to your email. Please review it with your team.
    </p>
  </div>
  <div style="background:#f8faff;padding:12px;text-align:center;border-top:1px solid #e8edf5;">
    <p style="font-size:0.7rem;color:#9ca3af;margin:0;">
      CyberGuard Security Platform | Automated Alert
    </p>
  </div>
</div>
</body>
</html>
"""


def _send_alert_email(
    recipient_email: str,
    recipient_name: str,
    client_name: str,
    parsed: dict,
    alert_severities: list
) -> bool:
    """Send a concise alert email for priority findings."""
    smtp_host = os.getenv("SMTP_HOST", "")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    smtp_user = os.getenv("SMTP_USER", "")
    smtp_pass = os.getenv("SMTP_PASSWORD", "")
    from_addr = os.getenv("EMAIL_FROM", smtp_user)
    from_name = os.getenv("EMAIL_FROM_NAME", "CyberGuard Security")

    if not all([smtp_host, smtp_user, smtp_pass]):
        logger.warning("Alert email skipped: SMTP not configured")
        return False

    counts      = parsed["counts"]
    score       = parsed["score"]
    alert_count = sum(counts.get(s, 0) for s in alert_severities)

    sev_colors = {"CRITICAL": "#c9184a", "HIGH": "#e76f00"}
    findings_rows_html = ""
    for sev in alert_severities:
        if counts.get(sev, 0) > 0:
            color = sev_colors.get(sev, "#374151")
            findings_rows_html += (
                f'<div style="display:flex;justify-content:space-between;'
                f'padding:6px 0;border-bottom:1px solid rgba(201,24,74,0.1);">'
                f'<span style="font-weight:700;color:{color};">{sev}</span>'
                f'<span style="color:#374151;">{counts[sev]} finding(s)</span>'
                f'</div>'
            )

    body_html = ALERT_EMAIL_HTML.format(
        contact_name=recipient_name,
        client_name=client_name,
        alert_count=alert_count,
        findings_rows=findings_rows_html,
        score=score,
        score_label=parsed["score_label"],
        score_icon=parsed["score_icon"],
    )

    subject = f"⚠ Security Alert: {alert_count} Priority Finding(s) — {client_name}"

    msg          = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = f"{from_name} <{from_addr}>"
    msg["To"]      = f"{recipient_name} <{recipient_email}>"
    msg.attach(MIMEText(body_html, "html"))

    ctx = ssl.create_default_context()
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, [recipient_email], msg.as_string())
        logger.info(f"Alert email sent to {recipient_email} for '{client_name}'")
        return True
    except Exception as e:
        logger.error(f"Alert email error: {e}")
        return False
