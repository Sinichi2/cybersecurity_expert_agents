"""
Orchestrator Agent — classifies the incoming query and routes it to the
appropriate specialist agents.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict

from langchain_core.messages import HumanMessage, SystemMessage

from graph.state import CyberSecState
from .base_agent import get_kimi_llm

logger = logging.getLogger(__name__)

ORCHESTRATOR_SYSTEM_PROMPT = """You are the Orchestrator of an elite cybersecurity analysis platform.

Your responsibilities:
1. Analyse the incoming query or target description
2. Extract the primary target (URL, domain, IP, code path, system description)
3. Classify the request into one or more of these categories:
   - system_analysis    → map architecture, identify components, data flows
   - penetration_test   → test for exploitable vulnerabilities
   - bug_hunt           → find security bugs (OWASP Top 10, logic flaws)
   - adaptive_defense   → hardening, incident response, threat mitigation
   - threat_intel       → threat actor profiling, IOC analysis, attribution
   - incident_response  → active incident triage and IR planning
   - code_audit         → source code security review
4. Determine which specialist agents are needed
5. Set the overall priority level

You MUST respond with ONLY a valid JSON object — no markdown fences, no prose:
{
  "target": "<extracted target URL, domain, IP, or description>",
  "classification": ["<category1>", "<category2>"],
  "specialists_needed": ["<agent1>", "<agent2>"],
  "analysis_scope": "<1-2 sentence description of what needs analysing>",
  "priority": "<critical|high|medium|low>",
  "rationale": "<brief explanation of routing decision>"
}

Valid specialist names: system_analyst, pentest, bug_hunter, adaptive_defense,
                        threat_intel, incident_responder, code_auditor

Examples:
- "Analyse https://example.com for vulnerabilities"
  → system_analyst, pentest, bug_hunter
- "We've been breached, attacker is on 10.0.0.5"
  → incident_responder, threat_intel, adaptive_defense  (priority: critical)
- "Review this Python Flask app for security issues"
  → code_auditor, bug_hunter
- "Harden our Linux web server"
  → system_analyst, adaptive_defense
"""

CLASSIFICATION_MAP = {
    "system_analysis": "system_analyst",
    "penetration_test": "pentest",
    "bug_hunt": "bug_hunter",
    "adaptive_defense": "adaptive_defense",
    "threat_intel": "threat_intel",
    "incident_response": "incident_responder",
    "code_audit": "code_auditor",
}


def build_orchestrator_node() -> Any:
    """Return the orchestrator node callable for LangGraph."""
    llm = get_kimi_llm(temperature=0.1)

    async def orchestrator_node(state: CyberSecState) -> Dict[str, Any]:
        query = state["query"]
        logger.info("[Orchestrator] Classifying query: %s", query[:80])

        messages = [
            SystemMessage(content=ORCHESTRATOR_SYSTEM_PROMPT),
            HumanMessage(content=f"Query to classify:\n\n{query}"),
        ]

        try:
            response = await llm.ainvoke(messages)
            raw = response.content.strip()

            # Strip markdown fences if model adds them
            raw = re.sub(r"^```(?:json)?\s*", "", raw)
            raw = re.sub(r"\s*```$", "", raw)

            parsed: Dict = json.loads(raw)
        except (json.JSONDecodeError, Exception) as exc:
            logger.warning("[Orchestrator] Parse error: %s — falling back", exc)
            # Graceful fallback: run all specialists
            parsed = {
                "target": query,
                "classification": ["system_analysis", "bug_hunt"],
                "specialists_needed": ["system_analyst", "bug_hunter"],
                "analysis_scope": query,
                "priority": "medium",
                "rationale": "Fallback due to classification error",
            }

        specialists = parsed.get("specialists_needed", [])
        # Deduplicate and validate
        valid_specialists = [
            s for s in dict.fromkeys(specialists)
            if s in CLASSIFICATION_MAP.values()
        ]

        logger.info("[Orchestrator] Routing to: %s", valid_specialists)

        return {
            "target": parsed.get("target", ""),
            "classification": parsed.get("classification", []),
            "specialists_needed": valid_specialists,
            "analysis_scope": parsed.get("analysis_scope", ""),
            "priority": parsed.get("priority", "medium"),
            "messages": [HumanMessage(content=f"[Orchestrator] {parsed.get('rationale', '')}")],
        }

    return orchestrator_node
