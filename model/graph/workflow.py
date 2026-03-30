"""
LangGraph Workflow — Cybersecurity Multi-Agent Orchestration.

Flow:
  START
    ↓
  orchestrator   ← classifies query, sets specialists_needed
    ↓  (fan-out via Send to all needed specialists in parallel)
  [system_analyst | pentest | bug_hunter | adaptive_defense |
   threat_intel | incident_responder | code_auditor]
    ↓  (all flow into)
  aggregator     ← merges findings, computes severity_counts
    ↓
  report_generator  ← writes final Markdown report
    ↓
  END
"""

from __future__ import annotations

from typing import Any, Dict, List

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from .state import CyberSecState

# Specialist registry — add new agents here
SPECIALIST_NODES = [
    "system_analyst",
    "pentest",
    "bug_hunter",
    "adaptive_defense",
    "threat_intel",
    "incident_responder",
    "code_auditor",
]


# ─────────────────────────────────────────────────────────────────────────────
# Routing logic
# ─────────────────────────────────────────────────────────────────────────────

def route_to_specialists(state: CyberSecState) -> List[Send] | str:
    """
    Fan-out: dispatch each needed specialist as a parallel Send.
    Falls through to aggregator if no specialists are required.
    """
    needed = [
        s for s in state.get("specialists_needed", [])
        if s in SPECIALIST_NODES
    ]
    if not needed:
        return "aggregator"
    return [Send(specialist, state) for specialist in needed]


# ─────────────────────────────────────────────────────────────────────────────
# Build the compiled graph
# ─────────────────────────────────────────────────────────────────────────────

def build_workflow(agent_nodes: Dict[str, Any]) -> Any:
    """
    Assemble the LangGraph StateGraph.

    agent_nodes: dict mapping node-name → async callable(state) → partial state update
        Required keys: orchestrator, system_analyst, pentest, bug_hunter,
                       adaptive_defense, threat_intel, incident_responder,
                       code_auditor, aggregator, report_generator
    """
    graph = StateGraph(CyberSecState)

    # ── Register nodes ────────────────────────────────────────────────────────
    graph.add_node("orchestrator", agent_nodes["orchestrator"])

    for specialist in SPECIALIST_NODES:
        if specialist in agent_nodes:
            graph.add_node(specialist, agent_nodes[specialist])

    graph.add_node("aggregator", agent_nodes["aggregator"])
    graph.add_node("report_generator", agent_nodes["report_generator"])

    # ── Edges ─────────────────────────────────────────────────────────────────
    graph.add_edge(START, "orchestrator")

    # Orchestrator → fan-out to specialists (or directly to aggregator)
    graph.add_conditional_edges(
        "orchestrator",
        route_to_specialists,
        SPECIALIST_NODES + ["aggregator"],
    )

    # Each specialist → aggregator
    for specialist in SPECIALIST_NODES:
        if specialist in agent_nodes:
            graph.add_edge(specialist, "aggregator")

    # Aggregator → report
    graph.add_edge("aggregator", "report_generator")

    # Report → end
    graph.add_edge("report_generator", END)

    return graph.compile()
