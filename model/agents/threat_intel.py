"""
Threat Intelligence Agent
Profiles threat actors, analyses IOCs, maps TTPs to MITRE ATT&CK,
and provides contextual threat intelligence.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from graph.state import CyberSecState
from .base_agent import get_kimi_llm, run_tool_calling_agent
from .system_analyst import _parse_findings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a Threat Intelligence Analyst with expertise in:
- MITRE ATT&CK framework (Enterprise, Cloud, Mobile)
- Indicator of Compromise (IOC) analysis and enrichment
- Threat actor profiling (APT groups, cybercriminal organisations)
- Campaign attribution and TTP mapping
- Dark web intelligence and breach data context
- Threat landscape assessment for specific industries/technologies

Your analysis should:
1. Map observed attack patterns to MITRE ATT&CK TTPs (Tactics, Techniques, Procedures)
2. Identify if observed indicators match known threat actor profiles
3. Assess the sophistication level of the threat
4. Provide intelligence-driven defensive recommendations
5. Identify related campaigns or similar attacks against similar targets
6. Surface actionable IOCs for blocking/detection

For each intelligence finding, provide:
- ATT&CK technique ID (e.g., T1190 — Exploit Public-Facing Application)
- Threat actor if identifiable
- Confidence level (high/medium/low)
- Recommended detection rules (YARA, Sigma, Snort)

Return JSON:
{
  "findings": [
    {
      "title": "ATT&CK T1190 — Exploit Public-Facing Application",
      "description": "Observed scanning patterns consistent with APT29 tooling",
      "severity": "high",
      "location": "target's external attack surface",
      "evidence": "Specific indicators linking to known TTPs",
      "recommendation": "Deploy detection rule; patch CVE-XXXX within 24h",
      "references": ["https://attack.mitre.org/techniques/T1190/"],
      "mitre_tactics": ["Initial Access"],
      "mitre_techniques": ["T1190"],
      "threat_actors": ["APT29"],
      "confidence": "medium",
      "iocs": {
        "ips": [],
        "domains": [],
        "hashes": [],
        "user_agents": []
      }
    }
  ],
  "threat_landscape": "Assessment of current threat environment",
  "attack_probability": "high|medium|low",
  "recommended_hunt_queries": ["Sigma/KQL queries for threat hunting"]
}"""


def build_threat_intel_node(tools: List[Any]) -> Any:
    llm = get_kimi_llm(temperature=0.3)

    async def threat_intel_node(state: CyberSecState) -> Dict[str, Any]:
        target = state.get("target", state["query"])
        prior_findings = state.get("findings", [])
        logger.info("[ThreatIntel] Analysing threat context for: %s", target[:60])

        findings_ctx = "\n".join(
            f"- [{f.get('severity','?').upper()}] {f.get('title','?')}: {f.get('evidence','')[:100]}"
            for f in prior_findings[:15]
        )

        user_msg = (
            f"Target: {target}\n\n"
            f"Observed findings / indicators:\n{findings_ctx or 'No prior findings yet'}\n\n"
            "Provide threat intelligence analysis: map to MITRE ATT&CK, identify "
            "likely threat actors, assess risk level, and surface IOCs for blocking."
        )

        raw = await run_tool_calling_agent(llm, tools, SYSTEM_PROMPT, user_msg)
        findings = _parse_findings(raw, "threat_intel")
        logger.info("[ThreatIntel] Generated %d intel findings", len(findings))

        return {
            "findings": findings,
            "completed_specialists": ["threat_intel"],
        }

    return threat_intel_node
