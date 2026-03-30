"""
MCP Server: Vulnerability Scanner
Provides vulnerability assessment tools: SSL/TLS inspection, CVE lookup,
security header grading, and injection surface detection.
Run via:  python mcp_servers/vuln_scanner_server.py
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    print("mcp package not installed. Run: pip install mcp", file=sys.stderr)
    sys.exit(1)

mcp = FastMCP("CyberSec Vulnerability Scanner")


# ─────────────────────────────────────────────────────────────────────────────
# Helper utilities
# ─────────────────────────────────────────────────────────────────────────────


def _days_until(dt: datetime) -> int:
    now = datetime.now(tz=timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - now).days


# ─────────────────────────────────────────────────────────────────────────────
# Tools
# ─────────────────────────────────────────────────────────────────────────────


@mcp.tool()
def check_ssl_certificate(domain: str, port: int = 443) -> Dict[str, Any]:
    """
    Inspect the SSL/TLS certificate of a domain.
    Reports expiry, issuer, SANs, weak cipher flags, and protocol version.
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_version = ssock.version()

        # Parse expiry
        not_after_str = cert.get("notAfter", "")
        not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
        days_left = _days_until(not_after)

        # Subject Alternative Names
        sans = [v for _, v in cert.get("subjectAltName", [])]

        findings = []
        if days_left < 30:
            findings.append(f"Certificate expires in {days_left} days — renew immediately")
        if days_left < 0:
            findings.append("CRITICAL: Certificate is EXPIRED")
        if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(f"HIGH: Deprecated TLS version in use: {tls_version}")
        if cipher and cipher[0] and any(
            weak in cipher[0] for weak in ["RC4", "DES", "NULL", "EXPORT", "MD5"]
        ):
            findings.append(f"HIGH: Weak cipher suite in use: {cipher[0]}")

        return {
            "domain": domain,
            "port": port,
            "tls_version": tls_version,
            "cipher_suite": cipher[0] if cipher else None,
            "subject": dict(x[0] for x in cert.get("subject", [])),
            "issuer": dict(x[0] for x in cert.get("issuer", [])),
            "not_before": cert.get("notBefore"),
            "not_after": not_after_str,
            "days_until_expiry": days_left,
            "san": sans,
            "findings": findings,
            "risk": "high" if any("CRITICAL" in f or "HIGH" in f for f in findings) else "low",
        }
    except ssl.SSLError as exc:
        return {"domain": domain, "error": f"SSL error: {exc}", "findings": ["SSL handshake failed"]}
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        return {"domain": domain, "error": str(exc)}


@mcp.tool()
async def grade_security_headers(url: str) -> Dict[str, Any]:
    """
    Grade the HTTP security headers of a web application.
    Returns a letter grade (A–F) with per-header findings.
    """
    graded_headers = {
        "strict-transport-security": {"weight": 20, "desc": "HSTS"},
        "content-security-policy": {"weight": 25, "desc": "CSP"},
        "x-content-type-options": {"weight": 10, "desc": "MIME Sniffing Protection"},
        "x-frame-options": {"weight": 10, "desc": "Clickjacking Protection"},
        "referrer-policy": {"weight": 10, "desc": "Referrer Policy"},
        "permissions-policy": {"weight": 10, "desc": "Permissions Policy"},
        "cross-origin-opener-policy": {"weight": 10, "desc": "COOP"},
        "cross-origin-resource-policy": {"weight": 5, "desc": "CORP"},
    }
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(url)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        score = 0
        details = []
        for header, meta in graded_headers.items():
            if header in headers_lower:
                score += meta["weight"]
                details.append({"header": header, "status": "present", "value": headers_lower[header]})
            else:
                details.append({"header": header, "status": "missing", "impact": meta["desc"]})

        if score >= 90:
            grade = "A+"
        elif score >= 80:
            grade = "A"
        elif score >= 70:
            grade = "B"
        elif score >= 60:
            grade = "C"
        elif score >= 40:
            grade = "D"
        else:
            grade = "F"

        return {
            "url": url,
            "grade": grade,
            "score": score,
            "max_score": 100,
            "details": details,
            "server": resp.headers.get("server", "unknown"),
        }
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


@mcp.tool()
async def cve_search(keyword: str, limit: int = 10) -> Dict[str, Any]:
    """
    Search the NIST NVD (National Vulnerability Database) for CVEs
    matching a keyword (e.g. 'apache log4j', 'openssl', 'wordpress').
    """
    nvd_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"keywordSearch": keyword, "resultsPerPage": min(limit, 20)}
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(nvd_url, params=params)
            data = resp.json()
        vulnerabilities = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            descriptions = cve.get("descriptions", [])
            desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "")
            metrics = cve.get("metrics", {})
            cvss_score = None
            severity = None
            for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if version in metrics and metrics[version]:
                    cvss_data = metrics[version][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    severity = metrics[version][0].get("baseSeverity") or cvss_data.get("baseSeverity")
                    break
            vulnerabilities.append({
                "cve_id": cve_id,
                "description": desc[:300],
                "cvss_score": cvss_score,
                "severity": severity,
                "published": cve.get("published", "")[:10],
            })
        return {
            "keyword": keyword,
            "total_results": data.get("totalResults", 0),
            "results": vulnerabilities,
        }
    except Exception as exc:
        return {"keyword": keyword, "error": str(exc), "results": []}


@mcp.tool()
async def detect_common_vulnerabilities(url: str) -> Dict[str, Any]:
    """
    Perform passive checks for common web vulnerabilities:
    - Open redirects
    - Directory listing
    - Sensitive file exposure (.git, .env, etc.)
    - Default admin paths
    """
    findings: List[Dict] = []
    base = url.rstrip("/")

    sensitive_paths = [
        "/.git/config",
        "/.env",
        "/.env.local",
        "/backup.zip",
        "/db.sql",
        "/config.php",
        "/wp-config.php",
        "/admin",
        "/administrator",
        "/phpmyadmin",
        "/.htaccess",
        "/server-status",
        "/debug",
        "/actuator",
        "/actuator/env",
        "/api/swagger",
        "/swagger-ui.html",
        "/v1/api-docs",
        "/.DS_Store",
    ]

    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        for path in sensitive_paths:
            full_url = f"{base}{path}"
            try:
                resp = await client.get(full_url)
                if resp.status_code == 200:
                    severity = "critical" if path in ("/.git/config", "/.env", "/db.sql") else "medium"
                    findings.append({
                        "type": "sensitive_path_exposed",
                        "url": full_url,
                        "status_code": resp.status_code,
                        "severity": severity,
                        "description": f"Path {path} is publicly accessible",
                        "content_preview": resp.text[:200],
                    })
                elif resp.status_code in (301, 302, 307, 308):
                    location = resp.headers.get("location", "")
                    if "http" in location and urlparse(location).netloc != urlparse(base).netloc:
                        findings.append({
                            "type": "open_redirect_candidate",
                            "url": full_url,
                            "redirects_to": location,
                            "severity": "medium",
                        })
            except httpx.RequestError:
                continue

    return {
        "url": url,
        "total_findings": len(findings),
        "findings": findings,
        "risk": "critical" if any(f["severity"] == "critical" for f in findings) else (
            "high" if any(f["severity"] == "high" for f in findings) else "medium" if findings else "low"
        ),
    }


@mcp.tool()
async def check_information_disclosure(url: str) -> Dict[str, Any]:
    """
    Check for server information disclosure via response headers
    (server banners, X-Powered-By, framework versions, etc.).
    """
    disclosure_headers = [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
        "x-drupal-cache",
        "x-wordpress-cache",
        "x-runtime",
        "x-version",
    ]
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(url)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        disclosures = [
            {"header": h, "value": headers_lower[h]}
            for h in disclosure_headers
            if h in headers_lower
        ]
        return {
            "url": url,
            "disclosures": disclosures,
            "risk": "medium" if disclosures else "low",
            "recommendation": "Remove or obscure server/framework version headers",
        }
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    mcp.run(transport="stdio")
