"""
MCP Server: Network Tools
Provides read-only / passive network reconnaissance tools.
Run via:  python mcp_servers/network_tools_server.py
"""

from __future__ import annotations

import asyncio, json, socket,subprocess,sys, httpx
from typing import Any, Dict, List, Optional
from fastmcp import FastMCP

mcp = FastMCP("CyberSec Network Tools")


# Tool implementations
@mcp.tool()
async def port_scan(
    host: str,
    start_port: int = 1,
    end_port: int = 1024,
    timeout: float = 0.5,
) -> Dict[str, Any]:
    """
    Scan a range of TCP ports on a host and report which are open.
    Limited to 1024 ports per call for safety.
    """
    end_port = min(end_port, start_port + 1023)  # cap at 1024 ports
    open_ports: List[Dict] = []

    async def check_port(port: int) -> Optional[Dict]:
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            await writer.wait_closed()
            return {"port": port, "state": "open", "protocol": "tcp"}
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

    tasks = [check_port(p) for p in range(start_port, end_port + 1)]
    results = await asyncio.gather(*tasks)
    open_ports = [r for r in results if r is not None]

    return {
        "host": host,
        "scanned_range": f"{start_port}-{end_port}",
        "open_ports": open_ports,
        "total_open": len(open_ports),
        "summary": f"Found {len(open_ports)} open TCP ports on {host}",
    }


#DNS Lookup, Reverse DNS, HTTP Header checker, CORS policy checker, robots.txt fetcher, and redirect tracer tools are defined below.
@mcp.tool()
def dns_lookup(domain: str) -> Dict[str, Any]:
    """Resolve DNS records for a domain (A, AAAA, reverse PTR)."""
    results: Dict[str, Any] = {"domain": domain, "records": {}}
    try:
        addr_info = socket.getaddrinfo(domain, None)
        ips = list({info[4][0] for info in addr_info})
        results["records"]["A/AAAA"] = ips

        # Reverse DNS for each IP
        reverse = {}
        for ip in ips[:5]:
            try:
                hostname, _, _ = socket.gethostbyaddr(ip)
                reverse[ip] = hostname
            except socket.herror:
                reverse[ip] = "no-reverse-record"
        results["records"]["PTR"] = reverse
        results["resolved"] = True
    except socket.gaierror as exc:
        results["resolved"] = False
        results["error"] = str(exc)
    return results


@mcp.tool()
def reverse_dns(ip_address: str) -> Dict[str, Any]:
    """Perform reverse DNS lookup for an IP address."""
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip_address)
        return {"ip": ip_address, "hostname": hostname, "aliases": aliases}
    except socket.herror as exc:
        return {"ip": ip_address, "hostname": None, "error": str(exc)}


@mcp.tool()
async def check_http_headers(url: str) -> Dict[str, Any]:
    """
    Fetch HTTP response headers and analyse security-relevant ones.
    Detects missing or misconfigured security headers.
    """
    security_headers = {
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Resource-Policy",
    }
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(url)
            headers = dict(resp.headers)
            present = {h for h in security_headers if h.lower() in {k.lower() for k in headers}}
            missing = security_headers - present
            return {
                "url": url,
                "status_code": resp.status_code,
                "server": headers.get("server", "unknown"),
                "headers": headers,
                "security_headers_present": list(present),
                "security_headers_missing": list(missing),
                "security_score": f"{len(present)}/{len(security_headers)}",
            }
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


@mcp.tool()
async def check_cors_policy(url: str) -> Dict[str, Any]:
    """Check the CORS configuration of an endpoint."""
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.options(
                url,
                headers={
                    "Origin": "https://evil.example.com",
                    "Access-Control-Request-Method": "GET",
                },
            )
            acao = resp.headers.get("access-control-allow-origin", "not-set")
            acac = resp.headers.get("access-control-allow-credentials", "false")
            findings = []
            if acao == "*":
                findings.append("CORS wildcard (*) — credentials cannot be sent but XS-Leaks possible")
            if acao == "https://evil.example.com":
                findings.append("CRITICAL: Origin reflection without validation — CORS misconfiguration")
            if acac.lower() == "true" and acao != "not-set":
                findings.append("HIGH: Access-Control-Allow-Credentials: true with permissive origin")
            return {
                "url": url,
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "findings": findings,
                "risk": "high" if any("CRITICAL" in f or "HIGH" in f for f in findings) else "low",
            }
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


@mcp.tool()
async def check_robots_txt(url: str) -> Dict[str, Any]:
    """
    Fetch and analyse robots.txt for information disclosure
    (hidden paths, admin panels, etc.).
    """
    base = url.rstrip("/")
    robots_url = f"{base}/robots.txt"
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(robots_url)
            if resp.status_code == 200:
                content = resp.text
                disallowed = [
                    line.split(":", 1)[1].strip()
                    for line in content.splitlines()
                    if line.lower().startswith("disallow:")
                ]
                interesting = [
                    p
                    for p in disallowed
                    if any(
                        kw in p.lower()
                        for kw in ["admin", "api", "config", "backup", "secret", "internal"]
                    )
                ]
                return {
                    "url": robots_url,
                    "status": "found",
                    "disallowed_paths": disallowed,
                    "interesting_paths": interesting,
                    "content_preview": content[:500],
                }
            return {"url": robots_url, "status": f"not found (HTTP {resp.status_code})"}
    except httpx.RequestError as exc:
        return {"url": robots_url, "error": str(exc)}


@mcp.tool()
async def trace_redirects(url: str) -> Dict[str, Any]:
    """Follow the redirect chain for a URL and report each hop."""
    chain: List[Dict] = []
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
            current = url
            for _ in range(10):  # max hops
                resp = await client.get(current)
                chain.append({
                    "url": current,
                    "status": resp.status_code,
                    "location": resp.headers.get("location"),
                })
                if resp.status_code not in (301, 302, 303, 307, 308):
                    break
                current = resp.headers.get("location", "")
                if not current:
                    break
        return {"original_url": url, "redirect_chain": chain, "hops": len(chain)}
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


if __name__ == "__main__":
    mcp.run(transport="stdio")
