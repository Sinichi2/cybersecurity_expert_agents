"""
LangGraph shared state definition for the Cybersecurity Multi-Agent System.

Uses Annotated reducers so that findings and messages accumulate correctly
when multiple specialist agents run in parallel (fan-out / fan-in pattern).
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, Dict, List, Optional, TypedDict
from dataclasses import dataclass
from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


# Finding schema (each specialist produces these)
@dataclass
class Finding(TypedDict):
    agent: str            # which specialist found this
    title: str            # short title
    description: str      # detailed description
    severity: str         # critical | high | medium | low | info
    location: str         # URL, file path, IP:port, code line etc.
    evidence: str         # raw evidence / snippet
    recommendation: str   # remediation advice
    references: List[str] # CVE, CWE, OWASP links etc.

# Top-level graph state
@dataclass
class CyberSecState(TypedDict):
    query: str
    target: str                        # extracted target (URL, domain, IP, code path)

    # Orchestrator output 
    classification: List[str]          # assigned categories
    specialists_needed: List[str]      # e.g. ["system_analyst", "pentest"]
    analysis_scope: str                # natural-language description of scope
    priority: str                      # critical | high | medium | low

    # Findings accumulate via operator.add reducer 
    findings: Annotated[List[Finding], operator.add]

    # Per-specialist completion tracking 
    completed_specialists: Annotated[List[str], operator.add]

    # Aggregated metadata 
    severity_counts: Dict[str, int]    # populated by aggregator
    affected_components: List[str]
    attack_vectors: List[str]

    # Final report 
    executive_summary: str
    final_report: str

    # LangGraph message history 
    messages: Annotated[List[BaseMessage], add_messages]

    # Error / status 
    error: Optional[str]

# Default / empty state factory
def make_initial_state(query: str) -> CyberSecState:
    return CyberSecState(
        query=query,
        target="",
        classification=[],
        specialists_needed=[],
        analysis_scope="",
        priority="medium",
        findings=[],
        completed_specialists=[],
        severity_counts={},
        affected_components=[],
        attack_vectors=[],
        executive_summary="",
        final_report="",
        messages=[],
        error=None,
    )
