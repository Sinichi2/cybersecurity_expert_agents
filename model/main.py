"""
CyberSec Expert Agents — Model Server
=======================================
A dedicated FastAPI + SlowAPI server that proxies requests to Kimi 2.5
(Moonshot AI). Provides:
  POST /v1/chat/completions  — OpenAI-compatible chat completions
  POST /v1/stream            — Streaming completions via SSE
  GET  /v1/models            — List available models
  GET  /health               — Health check

Rate limiting is stricter here since this server makes paid API calls.
"""

from __future__ import annotations
import json, logging, sys, time, httpx
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncGenerator, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

# Bootstrap sys.path so config / agents / graph are importable as flat packages
_MODEL_DIR = Path(__file__).parent
_ROOT_DIR  = _MODEL_DIR.parent
for _p in (str(_MODEL_DIR), str(_ROOT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from config.settings import settings

# Logging
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

# Rate limiter
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=settings.redis_url or "memory://",
    default_limits=["30/minute", "500/hour"],
)


# Pydantic schemas
class ChatMessage(BaseModel):
    role: str
    content: str

class ChatRequest(BaseModel):
    model: Optional[str] = None
    messages: List[ChatMessage]
    temperature: float = Field(default=0.3, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=1, le=32768)
    stream: bool = False
    top_p: float = Field(default=1.0, ge=0.0, le=1.0)


# Kimi API client helpers
def _get_kimi_client() -> httpx.AsyncClient:
    if not settings.has_kimi_key:
        raise HTTPException(
            status_code=503,
            detail="MOONSHOT_API_KEY not configured. Set it in .env file.",
        )
    return httpx.AsyncClient(
        base_url=settings.kimi_api_base,
        headers={
            "Authorization": f"Bearer {settings.moonshot_api_key}",
            "Content-Type": "application/json",
        },
        timeout=120.0,
    )


async def _kimi_chat(
    messages: List[Dict],
    model: str,
    temperature: float,
    max_tokens: int,
    stream: bool = False,
) -> Any:
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": stream,
    }
    async with _get_kimi_client() as client:
        resp = await client.post("/chat/completions", json=payload)
        if resp.status_code != 200:
            logger.error("Kimi API error %s: %s", resp.status_code, resp.text[:200])
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Kimi API error: {resp.text[:200]}",
            )
        return resp.json()


async def _kimi_stream(
    messages: List[Dict],
    model: str,
    temperature: float,
    max_tokens: int,
) -> AsyncGenerator[str, None]:
    """Yield Server-Sent Events from the Kimi streaming API."""
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": True,
    }
    async with _get_kimi_client() as client:
        async with client.stream("POST", "/chat/completions", json=payload) as resp:
            if resp.status_code != 200:
                error_body = await resp.aread()
                yield f"data: {json.dumps({'error': error_body.decode()})}\n\n"
                return
            async for line in resp.aiter_lines():
                if line.startswith("data: "):
                    yield f"{line}\n\n"
                    if line == "data: [DONE]":
                        break


# Lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "Model Server starting — model: %s, api_base: %s",
        settings.kimi_model,
        settings.kimi_api_base,
    )
    if not settings.has_kimi_key:
        logger.warning("MOONSHOT_API_KEY not set — inference endpoints will return 503")
    yield
    logger.info("Model Server shutting down.")


# App
app = FastAPI(
    title="CyberSec Model Server",
    description=(
        "OpenAI-compatible proxy server for Kimi 2.5 (Moonshot AI).\n"
        "Rate limited to protect API budget."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


# Routes

@app.get("/health")
@limiter.limit("60/minute")
async def health(request: Request):
    return {
        "status": "ok",
        "model": settings.kimi_model,
        "api_base": settings.kimi_api_base,
        "key_configured": settings.has_kimi_key,
        "timestamp": int(time.time()),
    }


@app.get("/v1/models")
@limiter.limit("30/minute")
async def list_models(request: Request):
    """List available Kimi models (mirrors OpenAI format)."""
    return {
        "object": "list",
        "data": [
            {
                "id": settings.kimi_model,
                "object": "model",
                "created": 1704067200,
                "owned_by": "moonshot-ai",
            },
            {"id": "moonshot-v1-8k", "object": "model", "created": 1704067200, "owned_by": "moonshot-ai"},
            {"id": "moonshot-v1-32k", "object": "model", "created": 1704067200, "owned_by": "moonshot-ai"},
            {"id": "moonshot-v1-128k", "object": "model", "created": 1704067200, "owned_by": "moonshot-ai"},
        ],
    }


@app.post("/v1/chat/completions")
@limiter.limit("20/minute")
async def chat_completions(request: Request, body: ChatRequest):
    """
    OpenAI-compatible chat completions endpoint.
    Supports both synchronous and streaming modes.
    Rate limited: 20 requests/minute per IP.
    """
    model = body.model or settings.kimi_model
    messages = [{"role": m.role, "content": m.content} for m in body.messages]

    if body.stream:
        return StreamingResponse(
            _kimi_stream(messages, model, body.temperature, body.max_tokens),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    result = await _kimi_chat(messages, model, body.temperature, body.max_tokens)
    return JSONResponse(content=result)


@app.post("/v1/stream")
@limiter.limit("20/minute")
async def stream_completions(request: Request, body: ChatRequest):
    """Dedicated SSE streaming endpoint (always streams)."""
    model = body.model or settings.kimi_model
    messages = [{"role": m.role, "content": m.content} for m in body.messages]
    return StreamingResponse(
        _kimi_stream(messages, model, body.temperature, body.max_tokens),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# Entry point

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.model_server_host,
        port=settings.model_server_port,
        reload=False,
        log_level=settings.log_level.lower(),
    )
