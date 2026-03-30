"""
System Analyst & Mapper Agent
Maps the target's architecture, identifies components, data flows,
attack surface, and technology stack.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List

from graph.state import CyberSecState, Finding
from .base_agent import get_kimi_llm, run_tool_calling_agent

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an expert System Analyst and Security Architect.

Your mission:
1. Map the complete system architecture of the target
2. Identify all components, services, dependencies, and technology stack
3. Trace data flows and trust boundaries
4. Identify the attack surface (exposed ports, services, APIs, endpoints)
5. Highlight architecture-level security weaknesses (single points of failure, over-privileged services, etc.)

Use the available tools to actively probe and map the target.

Structure your findings as a JSON array of finding objects:
{
  "findings": [
    {
      "title": "...",
      "description": "...",
      "severity": "critical|high|medium|low|info",
      "location": "URL, IP:port, or component name",
      "evidence": "what you observed",
      "recommendation": "how to fix or improve",
      "references": ["https://..."]
    }
  ],
  "architecture_summary": "2-3 sentence summary of the system",
  "attack_surface": ["list of exposed assets"],
  "technology_stack": ["list of detected technologies"],
  "trust_boundaries": ["description of trust boundaries"]
}

Always respond with valid JSON only."""


def build_system_analyst_node(tools: List[Any]) -> Any:
    llm = get_kimi_llm()

    async def system_analyst_node(state: CyberSecState) -> Dict[str, Any]:
        target = state.get("target", state["query"])
        scope = state.get("analysis_scope", "")
        logger.info("[SystemAnalyst] Analysing: %s", target[:60])

        user_msg = (
            f"Target: {target}\n"
            f"Scope: {scope}\n\n"
            "Map the system architecture and identify the attack surface. "
            "Use all available tools to gather information."
        )

        raw = await run_tool_calling_agent(llm, tools, SYSTEM_PROMPT, user_msg)

        findings = _parse_findings(raw, "system_analyst")
        logger.info("[SystemAnalyst] Found %d findings", len(findings))

        return {
            "findings": findings,
            "completed_specialists": ["system_analyst"],
        }

    return system_analyst_node


def _parse_findings(raw: str, agent_name: str) -> List[Finding]:
    try:
        import re
        raw = re.sub(r"^```(?:json)?\s*", "", raw.strip())
        raw = re.sub(r"\s*```$", "", raw)
        data = json.loads(raw)
        raw_findings = data.get("findings", [])
    except Exception:
        # If JSON parse fails, create a single informational finding from the text
        return [Finding(
            agent=agent_name,
            title="System Analysis Complete",
            description=raw[:2000],
            severity="info",
            location="target",
            evidence=raw[:500],
            recommendation="Review findings above",
            references=[],
        )]

    result: List[Finding] = []
    for f in raw_findings:
        result.append(Finding(
            agent=agent_name,
            title=f.get("title", "Finding"),
            description=f.get("description", ""),
            severity=f.get("severity", "info"),
            location=f.get("location", ""),
            evidence=f.get("evidence", ""),
            recommendation=f.get("recommendation", ""),
            references=f.get("references", []),
        ))
    return result
