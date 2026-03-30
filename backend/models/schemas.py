"""Pydantic request/response schemas for the backend API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ─────────────────────────────────────────────────────────────────────────────
# Request models
# ─────────────────────────────────────────────────────────────────────────────

class AnalysisRequest(BaseModel):
    query: str = Field(
        ...,
        min_length=5,
        max_length=4000,
        description="The security analysis request or target description",
        examples=["Analyse https://example.com for vulnerabilities"],
    )
    specialists: Optional[List[str]] = Field(
        default=None,
        description="Override specialist selection (optional). "
                    "Options: system_analyst, pentest, bug_hunter, "
                    "adaptive_defense, threat_intel, incident_responder, code_auditor",
    )


# ─────────────────────────────────────────────────────────────────────────────
# Response models
# ─────────────────────────────────────────────────────────────────────────────

class FindingResponse(BaseModel):
    agent: str
    title: str
    description: str
    severity: str
    location: str
    evidence: str
    recommendation: str
    references: List[str]


class AnalysisResponse(BaseModel):
    query: str
    target: str
    priority: str
    classification: List[str]
    specialists_used: List[str]
    severity_counts: Dict[str, int]
    affected_components: List[str]
    total_findings: int
    findings: List[FindingResponse]
    executive_summary: str
    final_report: str
    error: Optional[str] = None


class StreamEvent(BaseModel):
    event: str          # "agent_start" | "agent_complete" | "finding" | "report" | "error" | "done"
    agent: Optional[str] = None
    data: Optional[Any] = None
    message: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    kimi_configured: bool
    mcp_servers: List[str]
    version: str = "1.0.0"
