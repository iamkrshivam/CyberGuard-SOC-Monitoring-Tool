#!/usr/bin/env python3
"""
CyberGuard Framework - SSL/TLS Certificate Checker
Checks: certificate validity, expiry, weak ciphers, protocol versions,
        HSTS, self-signed detection, and hostname mismatch.
"""

import json
import logging
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger("cyberguard.ssl_checker")

# Re-use the finding factory from nmap_scan
from nmap_scan import make_finding


# ── Weak cipher/protocol flags ──────────────────────────────────────────────

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHERS   = {
    "RC4", "DES", "3DES", "MD5", "EXPORT", "NULL",
    "ANON", "ADH", "AECDH", "RC2", "IDEA"
}


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRYPOINT
# ─────────────────────────────────────────────────────────────────────────────

def run_ssl_check(
    target: str,
    scan_dir: Path,
    timestamp: str,
    config: dict
) -> list[dict]:
    """
    Perform SSL/TLS analysis on `target` (hostname or IP).
    Returns a list of normalized findings.
    Skips hosts that don't have port 443 open.
    """
    scan_dir.mkdir(parents=True, exist_ok=True)
    ssl_config = config.get("ssl", {})
    timeout    = ssl_config.get("timeout", 10)
    warn_days  = ssl_config.get("warn_days_before_expiry", 30)
    crit_days  = ssl_config.get("critical_days_before_expiry", 7)

    # Strip protocol prefix if user provided a URL
    host = target.replace("https://", "").replace("http://", "").split("/")[0]
    port = 443

    safe_target = host.replace(".", "_").replace(":", "_")
    json_out    = scan_dir / f"ssl_{safe_target}_{timestamp}.json"

    logger.info(f"Starting SSL check for {host}:{port}")
    findings = []
    ssl_data = {}

    # ── Check if port 443 is reachable first ──────────────────────────────────
    if not _port_open(host, port, timeout):
        findings.append(make_finding(
            title="No HTTPS on Port 443",
            severity="MEDIUM",
            description=f"{host} does not appear to have port 443 open. HTTPS may not be configured.",
            recommendation="Configure a valid TLS certificate and serve all traffic over HTTPS. Use certbot/Let's Encrypt for free certificates.",
            source="ssl",
            details={"host": host, "port": port}
        ))
        logger.info(f"Port 443 not open on {host}; skipping full SSL check")
        _save_json(json_out, {"host": host, "error": "port_443_closed"})
        return findings

    # ── Retrieve certificate ──────────────────────────────────────────────────
    try:
        cert, protocol, cipher = _get_cert_info(host, port, timeout)
        ssl_data = {
            "host": host,
            "port": port,
            "protocol": protocol,
            "cipher": cipher,
            "cert": {
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "notBefore": cert.get("notBefore"),
                "notAfter": cert.get("notAfter"),
                "serialNumber": cert.get("serialNumber"),
                "version": cert.get("version"),
                "subjectAltName": cert.get("subjectAltName", []),
            }
        }

        # ── Run all checks ────────────────────────────────────────────────────
        findings.extend(_check_expiry(host, cert, warn_days, crit_days))
        findings.extend(_check_self_signed(host, cert))
        findings.extend(_check_hostname(host, cert))
        findings.extend(_check_weak_protocol(host, protocol))
        findings.extend(_check_weak_cipher(host, cipher))
        findings.extend(_check_hsts(host, port, timeout))

        if not findings:
            findings.append(make_finding(
                title="SSL/TLS Configuration: Good",
                severity="INFO",
                description=f"{host} has a valid, non-expired certificate with a strong configuration.",
                recommendation="Continue monitoring certificate expiry. Set up automated renewal with certbot.",
                source="ssl",
                details=ssl_data
            ))

    except ssl.SSLError as e:
        findings.append(make_finding(
            title="SSL Handshake Error",
            severity="HIGH",
            description=f"SSL handshake failed for {host}:{port} — {e}",
            recommendation="Investigate SSL/TLS configuration. Ensure certificates are properly installed.",
            source="ssl",
            details={"host": host, "error": str(e)}
        ))
        logger.warning(f"SSL error for {host}: {e}")

    except Exception as e:
        logger.error(f"SSL check error for {host}: {e}", exc_info=True)
        findings.append(make_finding(
            title="SSL Check Failed",
            severity="INFO",
            description=f"SSL check could not complete for {host}: {e}",
            recommendation="Check certificate installation and try again.",
            source="ssl",
            details={"host": host, "error": str(e)}
        ))

    ssl_data["findings_count"] = len(findings)
    _save_json(json_out, ssl_data)
    logger.info(f"SSL check complete for {host}: {len(findings)} findings")
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# INDIVIDUAL CHECKS
# ─────────────────────────────────────────────────────────────────────────────

def _check_expiry(host: str, cert: dict, warn_days: int, crit_days: int) -> list[dict]:
    """Check certificate expiry and near-expiry."""
    findings = []
    not_after_str = cert.get("notAfter", "")
    if not not_after_str:
        return findings

    try:
        expiry = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now    = datetime.now(timezone.utc)
        delta  = (expiry - now).days

        if delta < 0:
            findings.append(make_finding(
                title="SSL Certificate EXPIRED",
                severity="CRITICAL",
                description=f"Certificate for {host} expired {abs(delta)} day(s) ago ({expiry.date()}). Visitors receive security warnings.",
                recommendation="Renew the certificate immediately. Use: certbot renew or your hosting panel.",
                source="ssl",
                details={"host": host, "expiry": str(expiry.date()), "days_expired": abs(delta)}
            ))
        elif delta <= crit_days:
            findings.append(make_finding(
                title=f"SSL Certificate Expires in {delta} Day(s)",
                severity="CRITICAL",
                description=f"Certificate for {host} expires in {delta} day(s) ({expiry.date()}).",
                recommendation="Renew certificate immediately before it causes service disruption.",
                source="ssl",
                details={"host": host, "expiry": str(expiry.date()), "days_remaining": delta}
            ))
        elif delta <= warn_days:
            findings.append(make_finding(
                title=f"SSL Certificate Expires Soon ({delta} Days)",
                severity="HIGH",
                description=f"Certificate for {host} expires in {delta} day(s) ({expiry.date()}).",
                recommendation="Schedule certificate renewal within the next 7 days.",
                source="ssl",
                details={"host": host, "expiry": str(expiry.date()), "days_remaining": delta}
            ))

    except (ValueError, TypeError) as e:
        logger.warning(f"Could not parse certificate expiry for {host}: {e}")

    return findings


def _check_self_signed(host: str, cert: dict) -> list[dict]:
    """Detect self-signed certificates (subject == issuer)."""
    try:
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer", []))
        if subject.get("commonName") and subject == issuer:
            return [make_finding(
                title="Self-Signed Certificate",
                severity="HIGH",
                description=f"{host} is using a self-signed certificate. Browsers will show security warnings to users.",
                recommendation="Replace with a CA-signed certificate. Use Let's Encrypt (free) or a commercial CA.",
                source="ssl",
                details={"host": host, "subject": subject, "issuer": issuer}
            )]
    except Exception:
        pass
    return []


def _check_hostname(host: str, cert: dict) -> list[dict]:
    """Check if the certificate covers the target hostname (SAN/CN match)."""
    try:
        san = cert.get("subjectAltName", [])
        san_names = [v for (k, v) in san if k == "DNS"]
        subject   = dict(x[0] for x in cert.get("subject", []))
        cn        = subject.get("commonName", "")

        all_names = san_names + ([cn] if cn else [])
        # Rough wildcard matching
        match = any(
            h.lstrip("*") in ("." + host) or h == host
            for h in all_names
        )
        if not match and all_names:
            return [make_finding(
                title="Certificate Hostname Mismatch",
                severity="CRITICAL",
                description=f"Certificate CN/SAN ({', '.join(all_names[:5])}) does not match {host}.",
                recommendation="Issue a new certificate that includes the correct hostname(s) as Subject Alternative Names.",
                source="ssl",
                details={"host": host, "cert_names": all_names}
            )]
    except Exception:
        pass
    return []


def _check_weak_protocol(host: str, protocol: str | None) -> list[dict]:
    """Flag deprecated TLS/SSL protocol versions."""
    if protocol and protocol in WEAK_PROTOCOLS:
        return [make_finding(
            title=f"Weak Protocol in Use: {protocol}",
            severity="CRITICAL" if "SSL" in protocol or protocol == "TLSv1" else "HIGH",
            description=f"{host} negotiated {protocol}, which is deprecated and vulnerable to BEAST/POODLE attacks.",
            recommendation=f"Disable {protocol} in your web server config. Accept TLS 1.2 minimum, prefer TLS 1.3.",
            source="ssl",
            details={"host": host, "protocol": protocol}
        )]
    return []


def _check_weak_cipher(host: str, cipher: tuple | None) -> list[dict]:
    """Flag weak cipher suites."""
    if not cipher:
        return []
    cipher_name = cipher[0] if cipher else ""
    for weak in WEAK_CIPHERS:
        if weak in cipher_name.upper():
            return [make_finding(
                title=f"Weak Cipher Suite: {cipher_name}",
                severity="HIGH",
                description=f"{host} is using weak cipher '{cipher_name}' which is cryptographically broken.",
                recommendation="Disable weak ciphers. Use ECDHE+AESGCM or CHACHA20 suites only.",
                source="ssl",
                details={"host": host, "cipher": cipher_name}
            )]
    return []


def _check_hsts(host: str, port: int, timeout: int) -> list[dict]:
    """Check for HTTP Strict Transport Security header."""
    try:
        import urllib.request
        import urllib.error
        req = urllib.request.Request(
            f"https://{host}/",
            headers={"User-Agent": "CyberGuard/1.0"}
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            if "strict-transport-security" not in headers:
                return [make_finding(
                    title="Missing HSTS Header",
                    severity="MEDIUM",
                    description=f"{host} does not send an HSTS (Strict-Transport-Security) header, allowing potential downgrade attacks.",
                    recommendation="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                    source="ssl",
                    details={"host": host}
                )]
    except Exception:
        pass  # Non-critical check; skip on error
    return []


# ─────────────────────────────────────────────────────────────────────────────
# LOW-LEVEL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _get_cert_info(host: str, port: int, timeout: int) -> tuple:
    """Return (cert_dict, protocol, cipher_tuple) for the given host:port."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode    = ssl.CERT_REQUIRED

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert     = ssock.getpeercert()
            protocol = ssock.version()
            cipher   = ssock.cipher()

    return cert, protocol, cipher


def _port_open(host: str, port: int, timeout: int) -> bool:
    """Return True if host:port accepts a TCP connection."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def _save_json(path: Path, data: dict) -> None:
    """Persist scan data as JSON."""
    try:
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
    except Exception as e:
        logger.warning(f"Could not save SSL JSON: {e}")
