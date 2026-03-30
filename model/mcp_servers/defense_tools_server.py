"""
MCP Server: Adaptive Defense Tools
Provides security hardening recommendations, incident response planning,
log analysis patterns, and firewall/WAF rule generation.
Run via:  python mcp_servers/defense_tools_server.py
"""

from __future__ import annotations

import json, re, sys

from typing import Any, Dict, List, Optional
from mcp.server.fastmcp import FastMCP


mcp = FastMCP("CyberSec Defense Tools")


# Tools
@mcp.tool()
def generate_hardening_recommendations(
    findings: List[Dict[str, Any]],
    system_type: str = "web_application",
) -> Dict[str, Any]:
    """
    Generate prioritised security hardening recommendations
    based on discovered findings.

    system_type: web_application | api | linux_server | windows_server | database
    """
    HARDENING_PLAYBOOK = {
        "missing_hsts": {
            "title": "Enable HTTP Strict Transport Security (HSTS)",
            "priority": "high",
            "steps": [
                "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                "Ensure all HTTP traffic redirects to HTTPS first",
                "Submit domain to HSTS preload list at hstspreload.org",
            ],
            "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
        },
        "missing_csp": {
            "title": "Implement Content Security Policy (CSP)",
            "priority": "high",
            "steps": [
                "Start with report-only mode: Content-Security-Policy-Report-Only",
                "Define strict allowlists for script-src, style-src, img-src",
                "Avoid unsafe-inline and unsafe-eval directives",
                "Configure report-uri or report-to directive",
            ],
            "references": ["https://content-security-policy.com/"],
        },
        "exposed_env": {
            "title": "Remove Exposed .env / Configuration Files",
            "priority": "critical",
            "steps": [
                "Immediately rotate all credentials found in the exposed file",
                "Block access at web server level (deny from all in .htaccess / Nginx config)",
                "Move secrets to environment variables or a secrets manager (Vault, AWS SSM)",
                "Implement a file-access audit and alert on future exposure",
            ],
        },
        "weak_tls": {
            "title": "Disable Weak TLS Versions",
            "priority": "high",
            "steps": [
                "Disable TLS 1.0 and 1.1; enforce TLS 1.2+",
                "Use strong cipher suites: ECDHE+AESGCM, ECDHE+AES256",
                "Enable Forward Secrecy via ECDHE key exchange",
                "Use Mozilla SSL Config Generator for Nginx/Apache settings",
            ],
            "references": ["https://ssl-config.mozilla.org/"],
        },
        "cors_misconfiguration": {
            "title": "Fix CORS Policy",
            "priority": "high",
            "steps": [
                "Maintain an explicit allowlist of trusted origins",
                "Never reflect the Origin header back without validation",
                "Do not use wildcard (*) with credentials: true",
                "Apply CORS policy per-route, not globally",
            ],
        },
        "default": {
            "title": "General Security Baseline",
            "priority": "medium",
            "steps": [
                "Keep all dependencies and packages up to date",
                "Implement centralised logging and SIEM integration",
                "Conduct regular penetration tests (at least annually)",
                "Follow the principle of least privilege for all service accounts",
                "Implement Web Application Firewall (WAF) in blocking mode",
            ],
        },
    }

    recommendations = []
    seen = set()

    for finding in findings:
        finding_type = finding.get("type", "")
        severity = finding.get("severity", "low")

        # Map finding types to playbook keys
        if "hsts" in finding_type or "strict-transport" in str(finding).lower():
            key = "missing_hsts"
        elif "csp" in finding_type or "content-security" in str(finding).lower():
            key = "missing_csp"
        elif ".env" in finding_type or "env" in str(finding.get("url", "")).lower():
            key = "exposed_env"
        elif "tls" in finding_type or "ssl" in finding_type or "cipher" in str(finding).lower():
            key = "weak_tls"
        elif "cors" in finding_type:
            key = "cors_misconfiguration"
        else:
            key = "default"

        if key not in seen:
            seen.add(key)
            rec = HARDENING_PLAYBOOK.get(key, HARDENING_PLAYBOOK["default"]).copy()
            rec["triggered_by"] = finding.get("description", finding_type)
            recommendations.append(rec)

    # Always add baseline if not many findings
    if "default" not in seen:
        baseline = HARDENING_PLAYBOOK["default"].copy()
        baseline["triggered_by"] = "General security baseline"
        recommendations.append(baseline)

    return {
        "system_type": system_type,
        "total_recommendations": len(recommendations),
        "recommendations": sorted(
            recommendations, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["priority"], 4)
        ),
    }


@mcp.tool()
def create_incident_response_plan(
    incident_type: str,
    affected_systems: List[str],
    severity: str = "high",
) -> Dict[str, Any]:
    """
    Generate a structured Incident Response (IR) plan for a given incident type.

    incident_type: data_breach | ransomware | ddos | web_compromise |
                   insider_threat | credential_stuffing | supply_chain
    """
    IR_TEMPLATES: Dict[str, Dict] = {
        "data_breach": {
            "phases": {
                "1_identification": [
                    "Confirm the breach scope — what data was accessed/exfiltrated",
                    "Identify the initial access vector (phishing, SQLi, exposed credentials)",
                    "Preserve evidence: logs, memory dumps, network captures",
                    "Notify CISO and legal team immediately",
                ],
                "2_containment": [
                    "Isolate affected systems from the network",
                    "Revoke compromised credentials and API keys",
                    "Block attacker IPs at firewall/CDN level",
                    "Disable compromised user accounts",
                ],
                "3_eradication": [
                    "Remove attacker-planted backdoors and web shells",
                    "Patch the exploited vulnerability",
                    "Scan all systems for indicators of compromise (IOCs)",
                    "Review and tighten access controls",
                ],
                "4_recovery": [
                    "Restore from clean backups taken before the breach",
                    "Re-enable services in a phased manner with enhanced monitoring",
                    "Force password resets for all potentially affected users",
                    "Notify affected users per regulatory requirements (GDPR, CCPA, etc.)",
                ],
                "5_lessons_learned": [
                    "Conduct a post-mortem within 5 business days",
                    "Update threat model and runbooks",
                    "Improve detection rules based on attacker TTPs",
                    "Implement additional security controls to prevent recurrence",
                ],
            },
            "regulatory_notifications": [
                "GDPR: notify DPA within 72 hours if EU data affected",
                "CCPA: notify California residents without unreasonable delay",
                "SEC: if publicly traded, assess materiality for disclosure",
            ],
        },
        "ransomware": {
            "phases": {
                "1_identification": [
                    "Identify the ransomware variant (check ransom note, file extensions)",
                    "Determine the encryption scope — which systems/files are affected",
                    "Check if data was exfiltrated before encryption (double extortion)",
                    "Do NOT pay ransom without consulting law enforcement and legal",
                ],
                "2_containment": [
                    "Immediately isolate all infected systems — pull network cables if needed",
                    "Disable shared drives and backup connections",
                    "Block C2 server domains/IPs at firewall",
                    "Preserve memory and disk images for forensics",
                ],
                "3_eradication": [
                    "Wipe and rebuild infected systems from known-good images",
                    "Remove persistence mechanisms (scheduled tasks, registry run keys)",
                    "Hunt for lateral movement artifacts across the environment",
                    "Reset all Active Directory credentials",
                ],
                "4_recovery": [
                    "Restore from offline/immutable backups",
                    "Verify backup integrity before restoring",
                    "Restore in priority order: critical systems first",
                    "Monitor restored systems for re-infection",
                ],
                "5_lessons_learned": [
                    "Implement network segmentation to limit blast radius",
                    "Deploy endpoint detection and response (EDR)",
                    "Test backup and restore procedures quarterly",
                    "Implement email filtering and user awareness training",
                ],
            },
        },
        "web_compromise": {
            "phases": {
                "1_identification": [
                    "Review access logs for suspicious requests (SQLi, RCE, file inclusion patterns)",
                    "Check for new/modified files (web shells, backdoors)",
                    "Identify the attack vector: SQLi, file upload, RFI/LFI, deserialization",
                    "Determine if there was lateral movement to backend systems",
                ],
                "2_containment": [
                    "Take affected web server offline or switch to maintenance mode",
                    "Block attacker source IPs at WAF/CDN level",
                    "Revoke all web application credentials and session tokens",
                    "Preserve web server logs and application logs",
                ],
                "3_eradication": [
                    "Remove all web shells and backdoors",
                    "Restore web application from version-controlled clean state",
                    "Patch the exploited vulnerability",
                    "Audit database for injected malicious content",
                ],
                "4_recovery": [
                    "Re-deploy application from clean repository with enhanced monitoring",
                    "Enable WAF in blocking mode with rules targeting observed attack patterns",
                    "Implement file integrity monitoring (FIM)",
                    "Enable real-time alerting on suspicious web traffic",
                ],
                "5_lessons_learned": [
                    "Implement SAST/DAST in the CI/CD pipeline",
                    "Conduct regular web application penetration testing",
                    "Apply input validation and parameterized queries",
                ],
            },
        },
    }

    template = IR_TEMPLATES.get(incident_type, IR_TEMPLATES.get("data_breach", {}))
    if not template:
        template = {"phases": {"1_general": ["Follow NIST SP 800-61 incident response lifecycle"]}}

    return {
        "incident_type": incident_type,
        "severity": severity,
        "affected_systems": affected_systems,
        "ir_plan": template.get("phases", {}),
        "regulatory_notifications": template.get("regulatory_notifications", []),
        "immediate_actions": [
            "Activate incident response team",
            "Open incident ticket and assign severity",
            "Start evidence preservation immediately",
            f"Notify: CISO, Legal, {'DPO, ' if severity == 'critical' else ''}IT leadership",
        ],
    }


@mcp.tool()
def generate_firewall_rules(
    open_ports: List[Dict[str, Any]],
    policy: str = "deny_all_allow_specific",
) -> Dict[str, Any]:
    """
    Generate firewall rules based on discovered open ports.
    policy: deny_all_allow_specific | allow_all_deny_specific
    """
    WELL_KNOWN_DANGEROUS = {
        21: "FTP — use SFTP instead",
        23: "Telnet — replace with SSH",
        25: "SMTP — ensure relay is restricted",
        445: "SMB — high risk if public-facing; block at perimeter",
        1433: "MS SQL Server — restrict to trusted IPs only",
        1521: "Oracle DB — restrict to trusted IPs only",
        3306: "MySQL/MariaDB — restrict to trusted IPs only",
        3389: "RDP — restrict to VPN/trusted IPs only",
        5432: "PostgreSQL — restrict to trusted IPs only",
        5900: "VNC — restrict to VPN/trusted IPs only",
        6379: "Redis — NEVER expose to internet",
        27017: "MongoDB — NEVER expose to internet",
    }
    ALLOWED_PUBLIC = {80, 443, 22}

    rules = []
    warnings = []

    for port_info in open_ports:
        port = port_info.get("port", 0)
        proto = port_info.get("protocol", "tcp")

        if port in WELL_KNOWN_DANGEROUS:
            warnings.append({
                "port": port,
                "risk": "high",
                "description": WELL_KNOWN_DANGEROUS[port],
            })
            rules.append(f"# WARNING: {WELL_KNOWN_DANGEROUS[port]}")
            rules.append(f"iptables -A INPUT -p {proto} --dport {port} -s 10.0.0.0/8 -j ACCEPT  # Only from internal")
            rules.append(f"iptables -A INPUT -p {proto} --dport {port} -j DROP")
        elif port in ALLOWED_PUBLIC:
            rules.append(f"iptables -A INPUT -p {proto} --dport {port} -j ACCEPT  # Standard public service")
        else:
            rules.append(f"iptables -A INPUT -p {proto} --dport {port} -s TRUSTED_CIDR -j ACCEPT  # Restrict access")
            rules.append(f"iptables -A INPUT -p {proto} --dport {port} -j DROP")

    # Default deny
    rules.extend([
        "",
        "# Default deny-all policy",
        "iptables -P INPUT DROP",
        "iptables -P FORWARD DROP",
        "iptables -P OUTPUT ACCEPT",
        "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
        "iptables -A INPUT -i lo -j ACCEPT",
    ])

    return {
        "policy": policy,
        "iptables_rules": rules,
        "warnings": warnings,
        "nftables_snippet": _generate_nftables(open_ports),
    }


def _generate_nftables(open_ports: List[Dict]) -> str:
    allowed = ", ".join(str(p["port"]) for p in open_ports if p["port"] in {22, 80, 443})
    return f"""
table inet filter {{
  chain input {{
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif "lo" accept
    tcp dport {{ {allowed or '80, 443'} }} accept
    # Add specific rules per port above
  }}
}}""".strip()


@mcp.tool()
def analyze_log_patterns(log_sample: str) -> Dict[str, Any]:
    """
    Analyse a sample of web/system logs for suspicious patterns:
    brute force, SQL injection attempts, directory traversal, scanner fingerprints.
    """
    patterns = {
        "sql_injection": re.compile(
            r"(?i)(union.{1,20}select|'--|\bOR\b.{1,10}=.{1,10}|\bDROP\b.{1,10}\bTABLE\b|xp_cmdshell|1=1|\" or \")",
            re.IGNORECASE,
        ),
        "directory_traversal": re.compile(r"\.\./|\.\.\%2[Ff]|%2e%2e"),
        "xss_attempt": re.compile(r"<script|javascript:|onerror=|onload=|alert\(", re.IGNORECASE),
        "scanner_ua": re.compile(
            r"(?i)(nikto|nmap|masscan|zgrab|nuclei|sqlmap|burpsuite|dirbuster|gobuster|ffuf)"
        ),
        "brute_force": None,  # detected by counting
        "rce_attempt": re.compile(r"(?i)(;ls|;id|;cat|;wget|;curl|\|cmd|\|bash|/etc/passwd)"),
        "lfi_attempt": re.compile(r"(?i)(/etc/passwd|/etc/shadow|/proc/self|php://filter|php://input)"),
    }

    findings: List[Dict] = []
    ip_counts: Dict[str, int] = {}
    lines = log_sample.strip().splitlines()

    ip_re = re.compile(r"\b(\d{1,3}\.){3}\d{1,3}\b")

    for line in lines:
        ips_in_line = ip_re.findall(line)
        for ip in ips_in_line:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

        for attack_type, pattern in patterns.items():
            if pattern and pattern.search(line):
                findings.append({
                    "type": attack_type,
                    "severity": "high" if attack_type in ("sql_injection", "rce_attempt") else "medium",
                    "line_preview": line[:200],
                    "ips_involved": ips_in_line[:3],
                })
                break  # one finding per line

    # Brute force: IPs with > 20 requests
    brute_force_ips = [ip for ip, count in ip_counts.items() if count > 20]
    if brute_force_ips:
        findings.append({
            "type": "brute_force",
            "severity": "high",
            "description": f"High request rate from IPs: {brute_force_ips[:10]}",
            "ips_involved": brute_force_ips[:10],
        })

    return {
        "lines_analyzed": len(lines),
        "total_findings": len(findings),
        "unique_ips": len(ip_counts),
        "top_ips": sorted(ip_counts.items(), key=lambda x: -x[1])[:10],
        "findings": findings,
        "ioc_ips": brute_force_ips[:10],
    }


@mcp.tool()
def assess_password_policy(
    policy_details: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Assess a password policy against NIST SP 800-63B and CIS benchmarks.
    policy_details keys: min_length, complexity_required, max_age_days, history_count, mfa_required, lockout_threshold
    """
    issues = []
    score = 100

    min_len = policy_details.get("min_length", 0)
    if min_len < 12:
        issues.append({
            "issue": f"Minimum password length is {min_len} — NIST recommends ≥ 12",
            "severity": "high",
            "fix": "Set minimum length to 12+ characters",
        })
        score -= 20

    max_age = policy_details.get("max_age_days", 999)
    if max_age < 30:
        issues.append({
            "issue": f"Forced password rotation every {max_age} days — NIST SP 800-63B discourages periodic expiry",
            "severity": "medium",
            "fix": "Remove periodic expiry; instead check against breached password databases",
        })
        score -= 10

    if not policy_details.get("mfa_required"):
        issues.append({
            "issue": "MFA is not required",
            "severity": "critical",
            "fix": "Enforce MFA for all accounts, especially privileged users",
        })
        score -= 30

    lockout = policy_details.get("lockout_threshold", 999)
    if lockout > 10:
        issues.append({
            "issue": f"Account lockout after {lockout} attempts is too permissive",
            "severity": "medium",
            "fix": "Lock accounts after 5–10 failed attempts; implement progressive delays",
        })
        score -= 10

    history = policy_details.get("history_count", 0)
    if history < 5:
        issues.append({
            "issue": f"Password history count ({history}) is too low",
            "severity": "low",
            "fix": "Retain history of last 10+ passwords",
        })
        score -= 5

    return {
        "policy_assessed": policy_details,
        "score": max(score, 0),
        "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "F",
        "issues": issues,
        "recommendations": [
            "Integrate with HaveIBeenPwned API to block known-breached passwords",
            "Use password managers and passphrases instead of complexity rules",
            "Enforce phishing-resistant MFA (FIDO2/WebAuthn)",
        ],
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
