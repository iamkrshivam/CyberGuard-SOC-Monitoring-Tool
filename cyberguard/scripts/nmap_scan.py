#!/usr/bin/env python3
"""
CyberGuard Framework - Nmap Port & Service Scanner
Wraps python-nmap to perform port scanning and convert results into
normalized Finding dicts compatible with the scoring engine.
"""

import json
import logging
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("cyberguard.nmap_scan")

# ── Finding factory ────────────────────────────────────────────────────────────

def make_finding(
    title: str,
    severity: str,
    description: str,
    recommendation: str,
    source: str = "nmap",
    details: dict | None = None
) -> dict:
    """Normalize a security finding into the standard dict schema."""
    return {
        "title": title,
        "severity": severity.upper(),
        "description": description,
        "recommendation": recommendation,
        "source": source,
        "details": details or {},
        "timestamp": datetime.now().isoformat()
    }


# ── Dangerous / notable port definitions ───────────────────────────────────────

CRITICAL_PORTS = {
    23:   ("Telnet Detected",    "CRITICAL", "Telnet transmits credentials in plaintext."),
    512:  ("rexec Detected",     "CRITICAL", "Remote execution service exposed."),
    513:  ("rlogin Detected",    "CRITICAL", "Insecure remote login service."),
    514:  ("rsh Detected",       "CRITICAL", "Remote shell — no authentication."),
    2049: ("NFS Exposed",        "CRITICAL", "Network File System may allow unauthorized access."),
    5900: ("VNC Exposed",        "CRITICAL", "VNC desktop sharing exposed to network."),
    6379: ("Redis Exposed",      "CRITICAL", "Redis with no authentication allows data theft/RCE."),
    27017:("MongoDB Exposed",    "CRITICAL", "MongoDB may be accessible without authentication."),
    9200: ("Elasticsearch Exposed","CRITICAL","Elasticsearch API publicly accessible."),
}

HIGH_PORTS = {
    21:   ("FTP Service Open",   "HIGH",  "FTP transmits data/credentials in plaintext."),
    25:   ("SMTP Open to World", "HIGH",  "Open SMTP relay may enable spam/spoofing."),
    110:  ("POP3 Cleartext",     "HIGH",  "POP3 without TLS exposes email credentials."),
    143:  ("IMAP Cleartext",     "HIGH",  "IMAP without TLS exposes email credentials."),
    1433: ("MSSQL Exposed",      "HIGH",  "Microsoft SQL Server accessible from network."),
    1521: ("Oracle DB Exposed",  "HIGH",  "Oracle Database port exposed."),
    3306: ("MySQL Exposed",      "HIGH",  "MySQL database accessible from network."),
    3389: ("RDP Exposed",        "HIGH",  "RDP brute-force risk; restrict access."),
    4444: ("Metasploit Default", "HIGH",  "Port associated with Metasploit listener."),
    5432: ("PostgreSQL Exposed", "HIGH",  "PostgreSQL accessible from network."),
    5984: ("CouchDB Exposed",    "HIGH",  "CouchDB HTTP API exposed."),
    8080: ("HTTP Proxy/Alt",     "HIGH",  "Alternate HTTP port; may expose dev/admin interfaces."),
    8443: ("HTTPS Alt Port",     "HIGH",  "Alternate HTTPS port may serve unprotected content."),
    11211:("Memcached Exposed",  "HIGH",  "Memcached — amplification DDoS risk."),
}

MEDIUM_PORTS = {
    22:   ("SSH Open",           "MEDIUM", "SSH exposed; ensure key-based auth, no root login."),
    80:   ("HTTP (Unencrypted)", "MEDIUM", "Unencrypted HTTP in use; redirect to HTTPS."),
    111:  ("RPC Port Mapper",    "MEDIUM", "RPC portmapper exposed; restrict to internal only."),
    389:  ("LDAP Exposed",       "MEDIUM", "LDAP may expose directory service."),
    445:  ("SMB/CIFS Open",      "MEDIUM", "SMB exposed; patch regularly for ransomware prevention."),
    873:  ("Rsync Open",         "MEDIUM", "Rsync without access control may leak files."),
}

INFO_PORTS = {
    443:  ("HTTPS",              "INFO",   "Encrypted web traffic — verify certificate is valid."),
    53:   ("DNS Open",           "INFO",   "DNS service; confirm recursion is limited."),
    587:  ("SMTP Submission",    "INFO",   "Mail submission port; ensure STARTTLS is enforced."),
    993:  ("IMAPS",              "INFO",   "Encrypted IMAP — good practice."),
    995:  ("POP3S",              "INFO",   "Encrypted POP3 — good practice."),
}

RECOMMENDATIONS = {
    "CRITICAL": "Immediately restrict or disable this service. Patch or replace with secure alternative.",
    "HIGH":     "Schedule remediation within 7 days. Apply firewall rules and monitor for exploitation.",
    "MEDIUM":   "Address within 30 days. Harden configuration and limit exposure.",
    "LOW":      "Review during next maintenance window. Apply best-practice hardening.",
    "INFO":     "No immediate action required. Include in regular security reviews.",
}


# ─────────────────────────────────────────────────────────────────────────────
# MAIN SCANNER
# ─────────────────────────────────────────────────────────────────────────────

def run_nmap_scan(
    target: str,
    scan_dir: Path,
    timestamp: str,
    config: dict
) -> list[dict]:
    """
    Execute an Nmap scan against `target` and return normalized findings.

    Tries python-nmap first; falls back to subprocess if unavailable.
    Saves raw XML and JSON output to `scan_dir`.
    """
    scan_dir.mkdir(parents=True, exist_ok=True)
    nmap_config = config.get("nmap", {})
    arguments   = nmap_config.get("default_arguments", "-sV -sC --open -T4")

    # Safe filename
    safe_target = target.replace(".", "_").replace("/", "_").replace(":", "_")
    json_out    = scan_dir / f"nmap_{safe_target}_{timestamp}.json"
    xml_out     = scan_dir / f"nmap_{safe_target}_{timestamp}.xml"

    logger.info(f"Starting Nmap scan: target={target} args={arguments}")
    findings = []

    try:
        import nmap  # python-nmap
        nm = nmap.PortScanner()
        nm.scan(hosts=target, arguments=f"{arguments} -oX {xml_out}")

        raw = {}
        for host in nm.all_hosts():
            raw[host] = nm[host]
            findings.extend(_parse_host(host, nm[host]))

        # Save JSON snapshot
        with open(json_out, "w") as f:
            json.dump(raw, f, indent=2, default=str)

        logger.info(f"Nmap scan complete for {target}: {len(findings)} findings")

    except ImportError:
        logger.warning("python-nmap not installed; falling back to subprocess")
        findings = _nmap_subprocess_fallback(target, arguments, json_out, xml_out)

    except Exception as e:
        logger.error(f"Nmap scan error for {target}: {e}", exc_info=True)
        findings.append(make_finding(
            title="Nmap Scan Error",
            severity="INFO",
            description=f"Nmap scan could not complete for {target}: {e}",
            recommendation="Check network connectivity and nmap installation.",
            source="nmap",
            details={"error": str(e), "target": target}
        ))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# RESULT PARSER
# ─────────────────────────────────────────────────────────────────────────────

def _parse_host(host: str, host_data: dict) -> list[dict]:
    """Convert python-nmap host data into normalized findings list."""
    findings = []
    protocols = host_data.all_protocols() if hasattr(host_data, "all_protocols") else []

    for proto in protocols:
        ports = host_data[proto].keys()
        for port in ports:
            port_info  = host_data[proto][port]
            state      = port_info.get("state", "")
            service    = port_info.get("name", "unknown")
            product    = port_info.get("product", "")
            version    = port_info.get("version", "")
            extrainfo  = port_info.get("extrainfo", "")

            if state != "open":
                continue

            # Build a version string
            version_str = " ".join(filter(None, [product, version, extrainfo])).strip()
            detail_str  = f"{service}" + (f" ({version_str})" if version_str else "")

            # Classify by port number
            port_int = int(port)
            finding = _classify_port(host, port_int, proto, service, detail_str)
            findings.append(finding)

            # Check for outdated service versions
            version_findings = _check_version_weakness(host, port_int, service, product, version)
            findings.extend(version_findings)

    # Check if too many ports are open (attack surface)
    if len(findings) > 20:
        findings.append(make_finding(
            title="Excessive Open Ports",
            severity="HIGH",
            description=f"{host} has {len([f for f in findings if 'Exposed' in f['title'] or 'Open' in f['title']])} open ports — large attack surface.",
            recommendation="Apply the principle of least privilege: close all unused ports with firewall rules.",
            source="nmap",
            details={"host": host, "open_port_count": len(findings)}
        ))

    return findings


def _classify_port(host: str, port: int, proto: str, service: str, detail: str) -> dict:
    """Return a finding for an open port based on its risk classification."""
    all_tables = [
        (CRITICAL_PORTS, "Immediately restrict or disable this service."),
        (HIGH_PORTS,     "Schedule remediation within 7 days."),
        (MEDIUM_PORTS,   "Address within 30 days."),
        (INFO_PORTS,     "No immediate action required."),
    ]

    for table, default_rec in all_tables:
        if port in table:
            title, severity, desc = table[port]
            return make_finding(
                title=f"{title} (Port {port}/{proto})",
                severity=severity,
                description=f"{desc} Detected on {host}:{port} — service: {detail}",
                recommendation=RECOMMENDATIONS.get(severity, default_rec),
                source="nmap",
                details={"host": host, "port": port, "proto": proto, "service": service, "version": detail}
            )

    # Unknown / generic open port
    return make_finding(
        title=f"Open Port {port}/{proto} ({service})",
        severity="LOW",
        description=f"Port {port}/{proto} is open on {host}, running: {detail or service}.",
        recommendation="Verify this service is required. Apply firewall rules if not in use.",
        source="nmap",
        details={"host": host, "port": port, "proto": proto, "service": service, "version": detail}
    )


def _check_version_weakness(
    host: str, port: int, service: str, product: str, version: str
) -> list[dict]:
    """Flag obviously outdated or vulnerable versions."""
    findings = []
    if not version:
        return findings

    weak_patterns = [
        ("OpenSSH",     ["4.", "5.", "6."], "OpenSSH version may be outdated. Upgrade to latest stable."),
        ("Apache",      ["1.", "2.0", "2.2"], "Apache version is End-of-Life. Upgrade to Apache 2.4+."),
        ("nginx",       ["0.", "1.0", "1.2", "1.4", "1.6", "1.8", "1.10", "1.12"], "nginx version is outdated. Upgrade to latest stable."),
        ("PHP",         ["4.", "5.", "7.0", "7.1", "7.2"], "PHP version is End-of-Life. Upgrade to PHP 8.1+."),
        ("MySQL",       ["5.0", "5.1", "5.5"], "MySQL version is outdated or EOL. Upgrade to 8.x."),
        ("vsftpd",      ["2.", "3.0.2"], "vsftpd may have known vulnerabilities. Upgrade and review config."),
        ("ProFTPD",     ["1.3.3", "1.3.4", "1.3.5"], "ProFTPD version may contain known CVEs."),
        ("Samba",       ["3.", "4.0", "4.1", "4.2", "4.3", "4.4", "4.5"], "Samba version may be vulnerable to EternalBlue-type exploits."),
    ]

    for sw, bad_versions, rec in weak_patterns:
        if sw.lower() in (product or "").lower():
            for bad_v in bad_versions:
                if version.startswith(bad_v):
                    findings.append(make_finding(
                        title=f"Outdated Software: {sw} {version}",
                        severity="HIGH",
                        description=f"{sw} {version} on {host}:{port} is outdated or End-of-Life.",
                        recommendation=rec,
                        source="nmap",
                        details={"host": host, "port": port, "product": product, "version": version}
                    ))
                    break

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# SUBPROCESS FALLBACK (when python-nmap not installed)
# ─────────────────────────────────────────────────────────────────────────────

def _nmap_subprocess_fallback(
    target: str, arguments: str, json_out: Path, xml_out: Path
) -> list[dict]:
    """Run nmap via subprocess and parse text output."""
    findings = []
    try:
        cmd = ["nmap"] + arguments.split() + ["-oX", str(xml_out), target]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if result.returncode != 0:
            raise RuntimeError(result.stderr)

        # Parse simple text for open ports
        open_ports = []
        for line in result.stdout.splitlines():
            if "/tcp" in line or "/udp" in line:
                parts = line.split()
                if parts and parts[1] == "open":
                    port_proto = parts[0]
                    service    = parts[2] if len(parts) > 2 else "unknown"
                    open_ports.append((port_proto, service))

        for port_proto, service in open_ports:
            port_int = int(port_proto.split("/")[0])
            proto    = port_proto.split("/")[1]
            finding  = _classify_port(target, port_int, proto, service, service)
            findings.append(finding)

        # Save raw output
        with open(json_out, "w") as f:
            json.dump({"raw_output": result.stdout, "target": target}, f, indent=2)

    except FileNotFoundError:
        findings.append(make_finding(
            title="Nmap Not Installed",
            severity="INFO",
            description="nmap binary not found. Install with: sudo apt install nmap",
            recommendation="Install nmap: sudo apt-get install -y nmap",
            source="nmap"
        ))
    except subprocess.TimeoutExpired:
        findings.append(make_finding(
            title="Nmap Scan Timeout",
            severity="INFO",
            description=f"Nmap scan timed out for {target}.",
            recommendation="Check target reachability and try again.",
            source="nmap"
        ))
    except Exception as e:
        logger.error(f"Subprocess nmap error: {e}")

    return findings
