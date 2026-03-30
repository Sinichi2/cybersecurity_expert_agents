"""
MCP Server: System Mapper
Provides system topology mapping, technology detection,
attack surface identification, and architecture analysis.
Run via:  python mcp_servers/system_mapper_server.py
"""

import json, re, sys, httpx
from __future__ import annotations
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse
from fastmcp import FastMCP

mcp = FastMCP("CyberSec System Mapper")

# Technology fingerprints database (simplified)
TECH_SIGNATURES = {
    "WordPress": {
        "headers": ["x-wordpress-cache"],
        "body": [r'wp-content/', r'wp-includes/', r'/wp-json/'],
        "meta": [r'<meta name=["\']generator["\'] content=["\']WordPress'],
    },
    "Drupal": {
        "headers": ["x-drupal-cache", "x-drupal-dynamic-cache"],
        "body": [r'/sites/default/files/', r'Drupal\.settings'],
        "meta": [r'<meta name=["\']generator["\'] content=["\']Drupal'],
    },
    "Joomla": {
        "body": [r'/components/com_', r'/modules/mod_'],
        "meta": [r'<meta name=["\']generator["\'] content=["\']Joomla'],
    },
    "React": {
        "body": [r'__reactFiber', r'data-reactroot', r'react-dom'],
    },
    "Next.js": {
        "headers": ["x-nextjs-cache", "x-powered-by: Next.js"],
        "body": [r'__NEXT_DATA__', r'/_next/static/'],
    },
    "Angular": {
        "body": [r'ng-version=', r'ng-app=', r'\[ngModule\]'],
    },
    "Vue.js": {
        "body": [r'__vue_app__', r'data-v-'],
    },
    "Django": {
        "headers": ["x-frame-options: SAMEORIGIN"],
        "body": [r'csrfmiddlewaretoken', r'django'],
    },
    "Laravel": {
        "headers": ["x-powered-by: PHP"],
        "body": [r'laravel_session', r'XSRF-TOKEN'],
    },
    "Express.js": {
        "headers": ["x-powered-by: Express"],
    },
    "Spring Boot": {
        "body": [r'Whitelabel Error Page', r'/actuator'],
    },
    "ASP.NET": {
        "headers": ["x-aspnet-version", "x-aspnetmvc-version", "x-powered-by: ASP.NET"],
    },
    "Nginx": {
        "headers": ["server: nginx"],
    },
    "Apache": {
        "headers": ["server: apache"],
    },
    "Cloudflare": {
        "headers": ["cf-ray", "cf-cache-status"],
    },
    "AWS CloudFront": {
        "headers": ["x-amz-cf-id", "via"],
    },
    "Fastly": {
        "headers": ["x-fastly-request-id", "fastly-restarts"],
    },
}


def _detect_from_response(resp: httpx.Response) -> List[str]:
    """Return list of detected technologies from a response."""
    detected = []
    headers_lower = {k.lower(): v.lower() for k, v in resp.headers.items()}
    body = resp.text.lower() if hasattr(resp, "text") else ""

    for tech, sigs in TECH_SIGNATURES.items():
        matched = False
        for h_sig in sigs.get("headers", []):
            h_key, _, h_val = h_sig.lower().partition(": ")
            if h_key in headers_lower:
                if not h_val or h_val in headers_lower[h_key]:
                    matched = True
                    break
        if not matched:
            for pattern in sigs.get("body", []):
                if re.search(pattern.lower(), body):
                    matched = True
                    break
        if not matched:
            for pattern in sigs.get("meta", []):
                if re.search(pattern.lower(), body):
                    matched = True
                    break
        if matched:
            detected.append(tech)
    return detected


# Tools
@mcp.tool()
async def detect_technologies(url: str) -> Dict[str, Any]:
    """
    Fingerprint the technology stack of a web application
    (CMS, frameworks, CDN, server software, etc.).
    """
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            resp = await client.get(url)
        detected = _detect_from_response(resp)
        headers = dict(resp.headers)
        return {
            "url": url,
            "status_code": resp.status_code,
            "detected_technologies": detected,
            "server_header": headers.get("server", "not disclosed"),
            "x_powered_by": headers.get("x-powered-by", "not disclosed"),
            "content_type": headers.get("content-type", "unknown"),
            "attack_surface_notes": _generate_attack_surface_notes(detected),
        }
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


def _generate_attack_surface_notes(techs: List[str]) -> List[str]:
    notes = []
    if "WordPress" in techs:
        notes.append("WordPress detected: check for outdated plugins/themes via /wp-json/wp/v2/plugins")
    if "Django" in techs:
        notes.append("Django detected: look for debug mode, admin panel at /admin")
    if "Spring Boot" in techs:
        notes.append("Spring Boot detected: check /actuator/env, /actuator/heapdump for sensitive data")
    if "Laravel" in techs:
        notes.append("Laravel detected: check .env exposure, debug mode")
    if "Nginx" in techs or "Apache" in techs:
        notes.append("Web server version disclosed — check for known CVEs")
    return notes


@mcp.tool()
async def map_api_endpoints(url: str) -> Dict[str, Any]:
    """
    Discover API endpoints by probing common API paths and
    parsing JavaScript files for endpoint patterns.
    """
    base = url.rstrip("/")
    api_paths = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/api/v3",
        "/v1",
        "/v2",
        "/graphql",
        "/graphiql",
        "/swagger",
        "/swagger.json",
        "/swagger.yaml",
        "/openapi.json",
        "/openapi.yaml",
        "/api-docs",
        "/api/swagger",
        "/swagger-ui.html",
        "/api/health",
        "/health",
        "/status",
        "/.well-known/openid-configuration",
        "/oauth/token",
        "/auth/token",
    ]
    discovered: List[Dict] = []
    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        for path in api_paths:
            try:
                resp = await client.get(f"{base}{path}")
                if resp.status_code not in (404, 410):
                    discovered.append({
                        "path": path,
                        "status": resp.status_code,
                        "content_type": resp.headers.get("content-type", ""),
                        "size": len(resp.content),
                    })
            except httpx.RequestError:
                continue

    return {
        "base_url": base,
        "discovered_endpoints": discovered,
        "total": len(discovered),
        "notes": ["Probe discovered endpoints for authentication requirements and input validation"],
    }


@mcp.tool()
async def identify_cloud_provider(domain: str) -> Dict[str, Any]:
    """
    Identify the cloud provider / hosting infrastructure for a domain
    based on DNS patterns, IP ranges, and HTTP headers.
    """
    cloud_patterns = {
        "AWS": ["amazonaws.com", "cloudfront.net", "aws"],
        "GCP": ["googleapis.com", "appspot.com", "gcp", "google"],
        "Azure": ["azure.com", "azurewebsites.net", "windows.net", "microsoft"],
        "Cloudflare": ["cloudflare"],
        "Vercel": ["vercel.app", "now.sh"],
        "Netlify": ["netlify.app", "netlify.com"],
        "Heroku": ["heroku.com", "herokussl.com"],
        "DigitalOcean": ["digitalocean", "do.co"],
        "Fastly": ["fastly"],
    }
    import socket

    try:
        addr_info = socket.getaddrinfo(domain, None)
        ips = list({info[4][0] for info in addr_info})
        reverse_names = []
        for ip in ips[:3]:
            try:
                hostname, _, _ = socket.gethostbyaddr(ip)
                reverse_names.append(hostname)
            except socket.herror:
                pass
    except socket.gaierror:
        ips = []
        reverse_names = []

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(f"https://{domain}")
        response_headers = dict(resp.headers)
    except Exception:
        response_headers = {}

    detected_providers = set()
    all_text = " ".join(reverse_names + list(response_headers.values())).lower()
    for provider, patterns in cloud_patterns.items():
        for pattern in patterns:
            if pattern in all_text:
                detected_providers.add(provider)
                break

    return {
        "domain": domain,
        "resolved_ips": ips,
        "reverse_dns": reverse_names,
        "detected_providers": list(detected_providers),
        "cloud_headers": {
            k: v
            for k, v in response_headers.items()
            if any(
                kw in k.lower()
                for kw in ["cf-", "x-amz", "x-goog", "x-azure", "via", "x-cache"]
            )
        },
    }


@mcp.tool()
async def enumerate_subdomains_passive(domain: str) -> Dict[str, Any]:
    """
    Passively enumerate subdomains using certificate transparency logs
    (crt.sh) — no active DNS brute-forcing.
    """
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
            )
            data = resp.json()
        subdomains = list({
            entry["name_value"].replace("*.", "")
            for entry in data
            if "name_value" in entry
        })
        subdomains.sort()
        interesting = [
            s for s in subdomains
            if any(
                kw in s.lower()
                for kw in ["admin", "api", "dev", "test", "staging", "vpn", "internal", "mail"]
            )
        ]
        return {
            "domain": domain,
            "source": "crt.sh (certificate transparency)",
            "total_found": len(subdomains),
            "subdomains": subdomains[:100],
            "interesting_subdomains": interesting,
        }
    except Exception as exc:
        return {"domain": domain, "error": str(exc)}


@mcp.tool()
async def analyze_javascript_sources(url: str) -> Dict[str, Any]:
    """
    Fetch inline/external JavaScript from a page and scan for
    hardcoded secrets, API keys, internal endpoints, and sensitive patterns.
    """
    secret_patterns = {
        "api_key": r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        "aws_key": r'AKIA[0-9A-Z]{16}',
        "private_key": r'-----BEGIN (RSA |EC )?PRIVATE KEY-----',
        "password": r'(?i)password\s*[=:]\s*["\']([^"\']{6,})["\']',
        "token": r'(?i)(token|bearer)\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{20,})["\']',
        "endpoint": r'https?://[a-zA-Z0-9.\-/_?=&%]+',
    }
    findings: List[Dict] = []
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            # Fetch main page
            resp = await client.get(url)
            page_html = resp.text

            # Find script tags / JS URLs
            js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', page_html)
            inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', page_html, re.DOTALL)

            all_js = "\n".join(inline_scripts)
            for js_url in js_urls[:10]:  # limit
                try:
                    full_js_url = js_url if js_url.startswith("http") else urljoin(url, js_url)
                    js_resp = await client.get(full_js_url)
                    all_js += "\n" + js_resp.text
                except Exception:
                    continue

            for pattern_name, pattern in secret_patterns.items():
                matches = re.findall(pattern, all_js)
                if matches and pattern_name != "endpoint":
                    for match in matches[:5]:
                        value = match if isinstance(match, str) else match[-1]
                        findings.append({
                            "type": pattern_name,
                            "severity": "critical" if pattern_name in ("aws_key", "private_key") else "high",
                            "value_preview": value[:30] + "...",
                        })
                elif pattern_name == "endpoint":
                    internal_endpoints = [
                        m for m in matches
                        if any(kw in m.lower() for kw in ["/api/", "/internal/", "/admin/", "localhost"])
                    ][:10]
                    if internal_endpoints:
                        findings.append({
                            "type": "internal_endpoints",
                            "severity": "info",
                            "endpoints": internal_endpoints,
                        })

        return {
            "url": url,
            "js_files_analyzed": len(js_urls),
            "findings": findings,
            "risk": "critical" if any(f["severity"] == "critical" for f in findings) else (
                "high" if any(f["severity"] == "high" for f in findings) else "low"
            ),
        }
    except httpx.RequestError as exc:
        return {"url": url, "error": str(exc)}


if __name__ == "__main__":
    mcp.run(transport="stdio")
