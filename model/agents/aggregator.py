"""
Aggregator Node — merges all specialist findings into a unified dataset.
Report Generator Node — produces the final detailed Markdown report via Kimi 2.5.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from typing import Any, Dict, List

from langchain_core.messages import HumanMessage, SystemMessage

from graph.state import CyberSecState
from .base_agent import get_kimi_llm, SEVERITY_ORDER, top_severity

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Aggregator
# ─────────────────────────────────────────────────────────────────────────────

def build_aggregator_node() -> Any:
    async def aggregator_node(state: CyberSecState) -> Dict[str, Any]:
        findings = state.get("findings", [])
        logger.info("[Aggregator] Merging %d findings from %s",
                    len(findings), state.get("completed_specialists", []))

        # Severity counts
        severity_counts = dict(Counter(
            f.get("severity", "info").lower() for f in findings
        ))

        # Affected components
        locations = list(dict.fromkeys(
            f.get("location", "").strip()
            for f in findings
            if f.get("location", "").strip()
        ))

        # Attack vectors (from pentest / threat_intel findings)
        vectors = list(dict.fromkeys(
            f.get("attack_vectors", f.get("description", ""))[:80]
            for f in findings
            if f.get("agent") in ("pentest", "threat_intel")
        ))

        return {
            "severity_counts": severity_counts,
            "affected_components": locations[:50],
            "attack_vectors": vectors[:20],
        }

    return aggregator_node


# ─────────────────────────────────────────────────────────────────────────────
# Report Generator
# ─────────────────────────────────────────────────────────────────────────────

REPORT_SYSTEM_PROMPT = """You are the Chief Security Officer compiling a professional security assessment report.

Write a comprehensive Markdown security report based on the provided findings data.
The report must include:

# Security Assessment Report

## Executive Summary
(2-3 paragraphs. Non-technical. Risk rating. Key numbers.)

## Scope & Methodology
(What was tested, which agents/techniques were used)

## Risk Summary
(Table: Severity counts. Top 3 most critical findings highlighted)

## Critical & High Severity Findings
(For each finding: title, technical description, exact location,
evidence, business impact, step-by-step remediation, references)

## Medium Severity Findings
(Same format, more concise)

## Low & Informational Findings
(Brief table format)

## Attack Path Analysis
(Narrative of how an attacker could chain findings into a full breach)

## Recommendations Roadmap
(Table: Priority | Action | Effort | Owner)

## Conclusion

Use exact locations (file:line, URL, IP:port) wherever available.
Use code blocks for evidence snippets.
Use ✅ ⚠️ 🔴 severity indicators.
Be precise and actionable — this report will be acted on by engineers."""


def build_report_generator_node() -> Any:
    llm = get_kimi_llm(temperature=0.4, max_tokens=8192)

    async def report_generator_node(state: CyberSecState) -> Dict[str, Any]:
        findings = state.get("findings", [])
        severity_counts = state.get("severity_counts", {})
        target = state.get("target", "Unknown target")
        query = state.get("query", "")
        completed = state.get("completed_specialists", [])

        logger.info("[ReportGenerator] Compiling report: %d findings, agents: %s",
                    len(findings), completed)

        # Sort findings by severity
        sorted_findings = sorted(
            findings,
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info").lower(), 99),
        )

        findings_json = json.dumps(sorted_findings[:80], indent=2, default=str)

        prompt = (
            f"Target: {target}\n"
            f"Original query: {query}\n"
            f"Agents executed: {', '.join(completed)}\n"
            f"Severity breakdown: {json.dumps(severity_counts)}\n"
            f"Affected locations: {', '.join(state.get('affected_components', [])[:10])}\n\n"
            f"## All Findings ({len(sorted_findings)} total)\n\n"
            f"```json\n{findings_json}\n```\n\n"
            "Generate the complete security assessment report now."
        )

        messages = [
            SystemMessage(content=REPORT_SYSTEM_PROMPT),
            HumanMessage(content=prompt),
        ]

        response = await llm.ainvoke(messages)
        report = response.content or "Report generation failed."

        # Executive summary = first paragraph of the report
        exec_summary = _extract_exec_summary(report)

        logger.info("[ReportGenerator] Report generated (%d chars)", len(report))

        return {
            "final_report": report,
            "executive_summary": exec_summary,
        }

    return report_generator_node


def _extract_exec_summary(report: str) -> str:
    """Extract the executive summary section from the Markdown report."""
    lines = report.splitlines()
    in_section = False
    summary_lines = []
    for line in lines:
        if "executive summary" in line.lower():
            in_section = True
            continue
        if in_section:
            if line.startswith("## "):
                break
            summary_lines.append(line)
    summary = "\n".join(summary_lines).strip()
    return summary[:1000] if summary else report[:500]
