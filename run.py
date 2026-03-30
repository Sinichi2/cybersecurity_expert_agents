"""
run.py — Single entry-point launcher for the CyberSec Expert Agents platform.

Usage:
  # Start both servers concurrently (recommended)
  python run.py

  # Start only the backend (agents + frontend)
  python run.py --backend

  # Start only the model server (Kimi 2.5 proxy)
  python run.py --model

  # Development mode (auto-reload)
  python run.py --dev
"""

from __future__ import annotations

import argparse, asyncio, logging, os, signal, sys
from pathlib import Path

# Bootstrap 
_ROOT  = Path(__file__).parent
_MODEL = _ROOT / "model"
for _p in (str(_MODEL), str(_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p) 

from model.config.settings import settings

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("run")


async def _run_uvicorn(app_str: str, host: str, port: int, reload: bool = False) -> None:
    """Spawn a uvicorn server as an asyncio subprocess."""
    args = [
        sys.executable, "-m", "uvicorn",
        app_str,
        "--host", host,
        "--port", str(port),
        "--log-level", settings.log_level.lower(),
    ]
    if reload:
        args.append("--reload")

    logger.info("Launching: %s on %s:%s", app_str, host, port)
    proc = await asyncio.create_subprocess_exec(*args, cwd=str(_ROOT))
    try:
        await proc.wait()
    except asyncio.CancelledError:
        proc.terminate()
        await proc.wait()


async def run_backend(reload: bool = False) -> None:
    """Start the FastAPI backend (agents + WebSocket + frontend)."""
    await _run_uvicorn(
        "backend.main:app",
        settings.backend_host,
        settings.backend_port,
        reload=reload,
    )


async def run_model_server(reload: bool = False) -> None:
    """Start the dedicated Kimi 2.5 model server."""
    await _run_uvicorn(
        "main:app",
        settings.model_server_host,
        settings.model_server_port,
        reload=reload,
    )


async def run_all(reload: bool = False) -> None:
    """Run backend + model server concurrently."""
    logger.info("=" * 60)
    logger.info("  CyberSec Expert Agents — Starting all services")
    logger.info("  Backend  : http://%s:%s", settings.backend_host, settings.backend_port)
    logger.info("  Model    : http://%s:%s", settings.model_server_host, settings.model_server_port)
    logger.info("  Docs     : http://%s:%s/docs", settings.backend_host, settings.backend_port)
    logger.info("=" * 60)

    async with asyncio.TaskGroup() as tg:
        tg.create_task(run_backend(reload=reload))
        tg.create_task(run_model_server(reload=reload))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CyberSec Expert Agents — multi-server launcher"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--backend", action="store_true", help="Start backend only")
    group.add_argument("--model",   action="store_true", help="Start model server only")
    parser.add_argument("--dev",    action="store_true", help="Enable auto-reload (development)")
    args = parser.parse_args()

    # Check for .env
    env_file = _ROOT / ".env"
    if not env_file.exists():
        logger.warning(
            ".env file not found. Copy .env.example → .env and set MOONSHOT_API_KEY."
        )

    if not settings.has_kimi_key:
        logger.warning(
            "MOONSHOT_API_KEY is not set — analysis endpoints will return 503. "
            "Add it to .env before submitting queries."
        )

    try:
        if args.backend:
            asyncio.run(run_backend(reload=args.dev))
        elif args.model:
            asyncio.run(run_model_server(reload=args.dev))
        else:
            asyncio.run(run_all(reload=args.dev))
    except KeyboardInterrupt:
        logger.info("Shutting down …")


if __name__ == "__main__":
    main()
