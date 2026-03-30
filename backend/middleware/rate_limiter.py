"""
Rate limiter configuration using SlowAPI (backed by in-memory or Redis).

Usage in route:
    @router.post("/analyse")
    @limiter.limit("10/minute")
    async def analyse(request: Request, ...):
        ...
"""

from __future__ import annotations

import logging
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from config.settings import settings

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Limiter instance
# ─────────────────────────────────────────────────────────────────────────────

def _get_storage_uri() -> str:
    """Use Redis if configured, otherwise in-memory."""
    if settings.redis_url:
        logger.info("Rate limiter using Redis: %s", settings.redis_url)
        return settings.redis_url
    return "memory://"


limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=_get_storage_uri(),
    default_limits=[
        f"{settings.rate_limit_global_per_minute}/minute",
    ],
)


# ─────────────────────────────────────────────────────────────────────────────
# Rate limit exceeded handler
# ─────────────────────────────────────────────────────────────────────────────

async def rate_limit_exceeded_handler(
    request: Request, exc: RateLimitExceeded
) -> JSONResponse:
    logger.warning(
        "Rate limit exceeded for %s on %s",
        get_remote_address(request),
        request.url.path,
    )
    return JSONResponse(
        status_code=429,
        content={
            "error": "rate_limit_exceeded",
            "detail": f"Too many requests. Retry after {exc.retry_after} seconds.",
            "retry_after": exc.retry_after,
        },
        headers={"Retry-After": str(exc.retry_after)},
    )


# ─────────────────────────────────────────────────────────────────────────────
# Per-endpoint limit strings (import from routes)
# ─────────────────────────────────────────────────────────────────────────────

ANALYSIS_LIMIT = f"{settings.rate_limit_analysis_per_minute}/minute"
HEALTH_LIMIT = "60/minute"
WS_LIMIT = f"{settings.rate_limit_analysis_per_minute}/minute"
