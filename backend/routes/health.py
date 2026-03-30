"""Health check endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request

from backend.middleware.rate_limiter import HEALTH_LIMIT, limiter
from backend.models.schemas import HealthResponse
from config.settings import settings

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
@limiter.limit(HEALTH_LIMIT)
async def health_check(request: Request) -> HealthResponse:
    """Service health check."""
    return HealthResponse(
        status="ok",
        kimi_configured=settings.has_kimi_key,
        mcp_servers=[
            "network_tools_server",
            "vuln_scanner_server",
            "system_mapper_server",
            "defense_tools_server",
        ],
    )


@router.get("/ready")
async def readiness(request: Request):
    """Kubernetes-style readiness probe."""
    if not settings.has_kimi_key:
        return {"ready": False, "reason": "MOONSHOT_API_KEY not configured"}
    return {"ready": True}
