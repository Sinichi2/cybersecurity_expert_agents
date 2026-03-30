"""
Analysis routes — REST endpoint and WebSocket streaming.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any, AsyncGenerator

# Ensure model/ is on sys.path (no-op if backend/main.py already did this)
_model = Path(__file__).parent.parent.parent / "model"
if str(_model) not in sys.path:
    sys.path.insert(0, str(_model))

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from backend.middleware.rate_limiter import ANALYSIS_LIMIT, WS_LIMIT, limiter
from backend.models.schemas import AnalysisRequest, AnalysisResponse, FindingResponse
from graph.state import CyberSecState, make_initial_state   # model/graph/state.py

logger = logging.getLogger(__name__)

router = APIRouter(tags=["analysis"])


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _get_compiled_graph(request: Request) -> Any:
    """Retrieve the pre-compiled LangGraph from app state."""
    graph = getattr(request.app.state, "compiled_graph", None)
    if graph is None:
        raise RuntimeError("LangGraph workflow not initialised. Check startup logs.")
    return graph


def _build_initial_state(req: AnalysisRequest) -> CyberSecState:
    state = make_initial_state(req.query)
    # Allow caller to override specialist selection
    if req.specialists:
        state["specialists_needed"] = req.specialists
    return state


def _state_to_response(state: CyberSecState) -> AnalysisResponse:
    raw_findings = state.get("findings", [])
    findings = [
        FindingResponse(
            agent=f.get("agent", ""),
            title=f.get("title", ""),
            description=f.get("description", ""),
            severity=f.get("severity", "info"),
            location=f.get("location", ""),
            evidence=f.get("evidence", ""),
            recommendation=f.get("recommendation", ""),
            references=f.get("references", []),
        )
        for f in raw_findings
    ]
    return AnalysisResponse(
        query=state.get("query", ""),
        target=state.get("target", ""),
        priority=state.get("priority", "medium"),
        classification=state.get("classification", []),
        specialists_used=state.get("completed_specialists", []),
        severity_counts=state.get("severity_counts", {}),
        affected_components=state.get("affected_components", []),
        total_findings=len(findings),
        findings=findings,
        executive_summary=state.get("executive_summary", ""),
        final_report=state.get("final_report", ""),
        error=state.get("error"),
    )


# ─────────────────────────────────────────────────────────────────────────────
# REST endpoint
# ─────────────────────────────────────────────────────────────────────────────

@router.post(
    "/analyse",
    response_model=AnalysisResponse,
    summary="Run full security analysis",
    description=(
        "Submit a security query. The orchestrator classifies it and dispatches "
        "specialist agents. Returns the complete report when done.\n\n"
        "**Rate limited**: "
        f"{ANALYSIS_LIMIT.split('/')[0]} requests per minute per IP."
    ),
)
@limiter.limit(ANALYSIS_LIMIT)
async def analyse(
    request: Request,
    body: AnalysisRequest,
) -> AnalysisResponse:
    graph = _get_compiled_graph(request)
    initial_state = _build_initial_state(body)

    logger.info("[API] /analyse — query: %s", body.query[:80])

    try:
        final_state: CyberSecState = await graph.ainvoke(initial_state)
        return _state_to_response(final_state)
    except Exception as exc:
        logger.exception("[API] Analysis failed: %s", exc)
        return AnalysisResponse(
            query=body.query,
            target="",
            priority="unknown",
            classification=[],
            specialists_used=[],
            severity_counts={},
            affected_components=[],
            total_findings=0,
            findings=[],
            executive_summary="",
            final_report="",
            error=str(exc),
        )


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket streaming endpoint
# ─────────────────────────────────────────────────────────────────────────────

@router.websocket("/ws/analyse")
async def ws_analyse(websocket: WebSocket) -> None:
    """
    WebSocket endpoint for streaming analysis events.

    Client sends: {"query": "...", "specialists": [...optional...]}
    Server streams JSON events:
      {"event": "agent_start", "agent": "pentest"}
      {"event": "finding", "data": {...}}
      {"event": "report", "data": "markdown..."}
      {"event": "done", "data": {...summary...}}
      {"event": "error", "message": "..."}
    """
    await websocket.accept()
    logger.info("[WS] Connection opened from %s", websocket.client)

    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=30)
        payload = json.loads(raw)
    except asyncio.TimeoutError:
        await websocket.send_json({"event": "error", "message": "Timeout waiting for query"})
        await websocket.close()
        return
    except json.JSONDecodeError:
        await websocket.send_json({"event": "error", "message": "Invalid JSON payload"})
        await websocket.close()
        return

    query = payload.get("query", "").strip()
    if not query or len(query) < 5:
        await websocket.send_json({"event": "error", "message": "Query too short (min 5 chars)"})
        await websocket.close()
        return

    graph = getattr(websocket.app.state, "compiled_graph", None)
    if graph is None:
        await websocket.send_json({"event": "error", "message": "Graph not initialised"})
        await websocket.close()
        return

    initial_state = make_initial_state(query)
    if payload.get("specialists"):
        initial_state["specialists_needed"] = payload["specialists"]

    logger.info("[WS] Streaming analysis for: %s", query[:60])

    try:
        async for chunk in graph.astream(initial_state, stream_mode="updates"):
            for node_name, node_output in chunk.items():
                if node_name == "orchestrator":
                    await websocket.send_json({
                        "event": "classified",
                        "agent": "orchestrator",
                        "data": {
                            "target": node_output.get("target"),
                            "classification": node_output.get("classification"),
                            "specialists_needed": node_output.get("specialists_needed"),
                            "priority": node_output.get("priority"),
                        },
                    })
                elif node_name in ("system_analyst", "pentest", "bug_hunter",
                                   "adaptive_defense", "threat_intel",
                                   "incident_responder", "code_auditor"):
                    new_findings = node_output.get("findings", [])
                    await websocket.send_json({
                        "event": "agent_complete",
                        "agent": node_name,
                        "data": {
                            "findings_count": len(new_findings),
                            "findings": new_findings[:50],  # cap for WS payload
                        },
                    })
                elif node_name == "aggregator":
                    await websocket.send_json({
                        "event": "aggregated",
                        "agent": "aggregator",
                        "data": {
                            "severity_counts": node_output.get("severity_counts"),
                            "affected_components": node_output.get("affected_components"),
                        },
                    })
                elif node_name == "report_generator":
                    await websocket.send_json({
                        "event": "report",
                        "agent": "report_generator",
                        "data": {
                            "final_report": node_output.get("final_report", ""),
                            "executive_summary": node_output.get("executive_summary", ""),
                        },
                    })

        await websocket.send_json({"event": "done"})

    except WebSocketDisconnect:
        logger.info("[WS] Client disconnected")
    except Exception as exc:
        logger.exception("[WS] Analysis error: %s", exc)
        try:
            await websocket.send_json({"event": "error", "message": str(exc)})
        except Exception:
            pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass
