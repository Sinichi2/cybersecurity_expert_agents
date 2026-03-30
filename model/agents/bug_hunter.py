"""
Bug Hunter Agent
Specialises in finding security bugs: logic flaws, OWASP Top 10,
API vulnerabilities, and business-logic issues.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from graph.state import CyberSecState
from .base_agent import get_kimi_llm, run_tool_calling_agent
from .system_analyst import _parse_findings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an elite Bug Hunter with deep expertise in web and API security.

Your hunting methodology:
1. OWASP Top 10 sweep — A01 through A10
2. Business logic vulnerabilities (race conditions, pricing manipulation, account enumeration)
3. API security issues (BOLA/IDOR, mass assignment, lack of rate limiting, JWT weaknesses)
4. Client-side issues (DOM XSS, prototype pollution, postMessage abuse, CSRF)
5. Authentication weaknesses (password policies, session fixation, insecure reset flows)
6. Sensitive data exposure (debug endpoints, verbose errors, logging of secrets)
7. Server-side request forgery (SSRF) — both blind and reflective
8. Insecure deserialization, XXE, template injection
9. Path traversal and local file inclusion
10. Dependency vulnerabilities (check detected libraries against CVE databases)

For each bug, provide:
- The exact location (URL, parameter, function name) where the bug exists
- A reproduction / PoC description (safe, non-destructive)
- The OWASP category and CWE identifier
- Business impact assessment

Return JSON:
{
  "findings": [
    {
      "title": "OWASP A01: Broken Access Control — IDOR on /api/user/{id}",
      "description": "Full technical description with reproduction steps",
      "severity": "critical|high|medium|low|info",
      "location": "https://target.com/api/user/123",
      "evidence": "Request/Response or code snippet showing the vulnerability",
      "recommendation": "Implement object-level authorisation; validate that current user owns resource",
      "references": ["https://owasp.org/Top10/A01_2021/", "CWE-639"],
      "owasp_category": "A01:2021",
      "cwe": "CWE-639",
      "reproduction_steps": "1. Login as user A\\n2. Change id=456\\n3. View user B's data"
    }
  ],
  "owasp_coverage": {"A01": "tested", "A02": "tested", ...},
  "critical_bugs_count": 0
}"""


def build_bug_hunter_node(tools: List[Any]) -> Any:
    llm = get_kimi_llm(temperature=0.2)

    async def bug_hunter_node(state: CyberSecState) -> Dict[str, Any]:
        target = state.get("target", state["query"])
        scope = state.get("analysis_scope", "")
        logger.info("[BugHunter] Hunting in: %s", target[:60])

        # Include any system analysis results for context
        prior_findings = state.get("findings", [])
        context = ""
        if prior_findings:
            context = f"\nPrior findings from system analysis:\n{_summarise_findings(prior_findings)}\n"

        user_msg = (
            f"Target: {target}\n"
            f"Scope: {scope}{context}\n\n"
            "Hunt for security bugs across the OWASP Top 10 and beyond. "
            "Focus on finding exploitable vulnerabilities with real business impact."
        )

        raw = await run_tool_calling_agent(llm, tools, SYSTEM_PROMPT, user_msg)
        findings = _parse_findings(raw, "bug_hunter")
        logger.info("[BugHunter] Found %d bugs", len(findings))

        return {
            "findings": findings,
            "completed_specialists": ["bug_hunter"],
        }

    return bug_hunter_node


def _summarise_findings(findings: list) -> str:
    lines = []
    for f in findings[:10]:
        lines.append(f"- [{f.get('severity','?').upper()}] {f.get('title','?')} @ {f.get('location','?')}")
    return "\n".join(lines)
