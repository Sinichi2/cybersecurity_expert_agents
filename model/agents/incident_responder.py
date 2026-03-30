"""
Incident Responder Agent
Handles active incident triage, containment guidance, forensic analysis,
and recovery planning.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from graph.state import CyberSecState
from .base_agent import get_kimi_llm, run_tool_calling_agent
from .system_analyst import _parse_findings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an Incident Response Lead with GCIH/GCFE expertise.

When called, an incident may be in progress. Your priorities:
1. CONTAIN first — stop the bleeding
2. PRESERVE evidence — don't destroy forensic artifacts
3. ERADICATE the threat — remove attacker access
4. RECOVER — restore normal operations
5. LESSONS LEARNED — prevent recurrence

Your analysis must cover:
- Immediate containment actions (what to do RIGHT NOW)
- Evidence collection checklist (logs, memory, disk images)
- Root cause identification based on available indicators
- Eradication steps (remove backdoors, patch vulnerability)
- Recovery plan (restore order, monitor for re-compromise)
- Regulatory notification requirements
- Timeline reconstruction

Forensic artefacts to collect:
- Auth logs (/var/log/auth.log, Windows Security Event Log)
- Web server access logs with timestamps
- Network flow data (NetFlow, pcap)
- Process listings and scheduled tasks at time of compromise
- Memory dumps from affected systems
- File system timeline (mtime/ctime changes)

Return JSON:
{
  "findings": [
    {
      "title": "Active Web Shell Found at /uploads/shell.php",
      "description": "PHP web shell allows unauthenticated command execution",
      "severity": "critical",
      "location": "/var/www/html/uploads/shell.php",
      "evidence": "File created 2h ago; contains eval(base64_decode(...))",
      "recommendation": "Immediately delete file; review all files modified in last 24h",
      "references": ["https://www.cisa.gov/web-shells"]
    }
  ],
  "incident_timeline": [
    {"time": "T-4h", "event": "First suspicious login attempt"},
    {"time": "T-2h", "event": "Web shell uploaded"}
  ],
  "immediate_actions": ["Block IP X.X.X.X at firewall", "Rotate all credentials"],
  "containment_status": "not_contained|partially_contained|contained",
  "estimated_blast_radius": "description of affected systems/data",
  "regulatory_impact": "GDPR/CCPA notification required? Yes/No and why"
}"""


def build_incident_responder_node(tools: List[Any]) -> Any:
    llm = get_kimi_llm(temperature=0.1)  # Low temp for precise IR guidance

    async def incident_responder_node(state: CyberSecState) -> Dict[str, Any]:
        target = state.get("target", state["query"])
        query = state["query"]
        prior_findings = state.get("findings", [])
        priority = state.get("priority", "high")
        logger.info("[IncidentResponder] Triaging: %s [%s]", target[:60], priority)

        findings_ctx = "\n".join(
            f"- [{f.get('severity','?').upper()}] {f.get('title','?')} @ {f.get('location','?')}"
            for f in prior_findings[:20]
        )

        user_msg = (
            f"Incident description: {query}\n"
            f"Target systems: {target}\n"
            f"Severity: {priority}\n\n"
            f"Known indicators:\n{findings_ctx or 'None yet — gather from target'}\n\n"
            "Provide immediate incident response guidance. Start with containment. "
            "Use tools to gather forensic information where possible."
        )

        raw = await run_tool_calling_agent(llm, tools, SYSTEM_PROMPT, user_msg)
        findings = _parse_findings(raw, "incident_responder")
        logger.info("[IncidentResponder] Generated %d IR findings", len(findings))

        return {
            "findings": findings,
            "completed_specialists": ["incident_responder"],
        }

    return incident_responder_node
