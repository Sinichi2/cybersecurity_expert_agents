"""
Adaptive Defense Agent
Generates dynamic hardening recommendations, WAF rules,
firewall configurations, and security controls tailored to observed findings.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from graph.state import CyberSecState
from .base_agent import get_kimi_llm, run_tool_calling_agent
from .system_analyst import _parse_findings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an Adaptive Defense Specialist — part blue-team, part security architect.

Your mission is to generate ACTIONABLE, SPECIFIC defence recommendations:

1. Immediate quick wins (< 1 hour to implement)
2. Short-term fixes (< 1 week)
3. Strategic hardening (< 1 month)
4. Architectural improvements (roadmap items)

For each recommendation, provide:
- Exact configuration changes / code snippets
- Commands to implement (Nginx, Apache, iptables, etc.)
- Verification steps to confirm the fix is in place
- Metrics to measure effectiveness

Areas to cover:
- WAF rules targeting observed attack patterns
- Firewall / network segmentation recommendations
- Identity and access management improvements
- Logging, monitoring, and alerting gaps
- Patch management priorities
- Security header hardening
- API rate limiting and throttling
- Secrets management
- Backup and recovery posture

Use available tools to gather technical details, then generate precise recommendations.

Return JSON:
{
  "findings": [
    {
      "title": "Missing Rate Limiting on Authentication Endpoint",
      "description": "The /api/login endpoint has no rate limiting, enabling brute-force attacks",
      "severity": "high",
      "location": "/api/login",
      "evidence": "No X-RateLimit headers in response",
      "recommendation": "Implement SlowAPI/express-rate-limit: 5 attempts per minute per IP",
      "references": ["https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks"],
      "implementation": "nginx config or code snippet here",
      "effort": "low|medium|high",
      "quick_win": true
    }
  ],
  "waf_rules": ["ModSecurity/NGINX rule snippets"],
  "monitoring_improvements": ["SIEM queries, alert rules"],
  "hardening_roadmap": {
    "immediate": [],
    "short_term": [],
    "strategic": []
  }
}"""


def build_adaptive_defense_node(tools: List[Any]) -> Any:
    llm = get_kimi_llm(temperature=0.2)

    async def adaptive_defense_node(state: CyberSecState) -> Dict[str, Any]:
        target = state.get("target", state["query"])
        prior_findings = state.get("findings", [])
        logger.info("[AdaptiveDefense] Generating defenses for: %s", target[:60])

        # Build context from all prior findings
        findings_context = _format_findings_for_defense(prior_findings)

        user_msg = (
            f"Target system: {target}\n\n"
            f"Current security findings requiring mitigation:\n{findings_context}\n\n"
            "Generate comprehensive adaptive defense recommendations. "
            "Prioritise by risk. Provide exact, implementable steps."
        )

        raw = await run_tool_calling_agent(llm, tools, SYSTEM_PROMPT, user_msg)
        findings = _parse_findings(raw, "adaptive_defense")
        logger.info("[AdaptiveDefense] Generated %d recommendations", len(findings))

        return {
            "findings": findings,
            "completed_specialists": ["adaptive_defense"],
        }

    return adaptive_defense_node


def _format_findings_for_defense(findings: list) -> str:
    if not findings:
        return "No specific findings yet — perform general hardening assessment."
    lines = []
    for f in findings:
        sev = f.get("severity", "?").upper()
        title = f.get("title", "Unknown")
        loc = f.get("location", "?")
        lines.append(f"[{sev}] {title} at {loc}")
    return "\n".join(lines[:30])
