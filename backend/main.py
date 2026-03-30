"""
CyberSec Expert Agents — FastAPI Backend
=========================================
Exposes:
  POST /api/analyse          — synchronous full analysis
  WS   /api/ws/analyse       — streaming WebSocket analysis
  GET  /api/health           — health check
  GET  /api/ready            — readiness probe
  GET  /                     — serves frontend (index.html)

Rate limiting: SlowAPI (in-memory by default, Redis if REDIS_URL is set)
"""

from __future__ import annotations

# ── Path bootstrap MUST come before any model-package imports ─────────────────
import sys
from pathlib import Path

_ROOT  = Path(__file__).parent.parent          # repo root
_MODEL = _ROOT / "model"                       # repo root / model/
for _p in (str(_MODEL), str(_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
# ─────────────────────────────────────────────────────────────────────────────

import asyncio
import logging
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from config.settings import settings   # model/config/settings.py

# ─────────────────────────────────────────────────────────────────────────────
# Logging setup
# ─────────────────────────────────────────────────────────────────────────────

structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(
        getattr(logging, settings.log_level.upper(), logging.INFO)
    )
)
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Lifespan: build agents + graph on startup; clean up on shutdown
# ─────────────────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting CyberSec Expert Agents backend …")

    if not settings.has_kimi_key:
        logger.warning(
            "MOONSHOT_API_KEY is not set. "
            "Copy .env.example → .env and add your Moonshot AI key. "
            "The /analyse endpoint will fail until the key is configured."
        )

    try:
        from agents.factory import build_all_agent_nodes   # model/agents/factory.py
        from graph.workflow import build_workflow           # model/graph/workflow.py

        agent_nodes = await build_all_agent_nodes()
        compiled_graph = build_workflow(agent_nodes)
        app.state.compiled_graph = compiled_graph
        app.state.mcp_client = agent_nodes.get("__mcp_client__")
        logger.info("LangGraph workflow compiled and ready.")
    except Exception as exc:
        logger.error("Failed to build agent workflow: %s", exc, exc_info=True)
        app.state.compiled_graph = None
        app.state.mcp_client = None

    yield  # ← application runs here

    # Shutdown
    logger.info("Shutting down …")
    mcp_client = getattr(app.state, "mcp_client", None)
    if mcp_client is not None:
        try:
            await mcp_client.__aexit__(None, None, None)
            logger.info("MCP client closed.")
        except Exception as exc:
            logger.warning("Error closing MCP client: %s", exc)


# ─────────────────────────────────────────────────────────────────────────────
# App factory
# ─────────────────────────────────────────────────────────────────────────────

def create_app() -> FastAPI:
    from backend.middleware.rate_limiter import limiter, rate_limit_exceeded_handler
    from backend.routes.analysis import router as analysis_router
    from backend.routes.health import router as health_router

    app = FastAPI(
        title="CyberSec Expert Agents",
        description=(
            "Multi-agent cybersecurity analysis platform powered by Kimi 2.5 + LangGraph.\n\n"
            "Agents: Orchestrator · System Analyst · Penetration Tester · Bug Hunter · "
            "Adaptive Defense · Threat Intelligence · Incident Responder · Code Auditor"
        ),
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # ── Rate limiter ──────────────────────────────────────────────────────────
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
    app.add_middleware(SlowAPIMiddleware)

    # ── CORS ──────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    # ── API routers ───────────────────────────────────────────────────────────
    app.include_router(health_router, prefix="/api")
    app.include_router(analysis_router, prefix="/api")

    # ── Serve frontend ────────────────────────────────────────────────────────
    frontend_dir = _ROOT / "frontend"
    if frontend_dir.exists():
        app.mount(
            "/static",
            StaticFiles(directory=str(frontend_dir)),
            name="static",
        )

        @app.get("/", include_in_schema=False)
        async def serve_frontend(request: Request):
            index = frontend_dir / "index.html"
            if index.exists():
                return FileResponse(str(index))
            return JSONResponse({"message": "CyberSec Expert Agents API", "docs": "/docs"})

    # ── Global error handler ──────────────────────────────────────────────────
    @app.exception_handler(Exception)
    async def global_error_handler(request: Request, exc: Exception):
        logger.error("Unhandled error on %s: %s", request.url.path, exc, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"error": "internal_server_error", "detail": str(exc)},
        )

    return app


app = create_app()
