# ─── CyberSec Expert Agents — Makefile ───────────────────────────────────────
.PHONY: install install-dev run run-backend run-model run-dev lint format clean

PYTHON  ?= python
UV      ?= uv
PIP     ?= pip

# ─── Setup ────────────────────────────────────────────────────────────────────

install:
	@echo "Installing dependencies..."
	$(PIP) install -r requirements.txt
	@echo "Done. Copy .env.example → .env and set MOONSHOT_API_KEY."

install-uv:
	@echo "Installing with uv (faster)..."
	cd model && $(UV) sync
	@echo "Done."

install-dev:
	$(PIP) install -r requirements.txt
	$(PIP) install pytest pytest-asyncio

env:
	@test -f .env || (cp .env.example .env && echo "Created .env — add your MOONSHOT_API_KEY")

# ─── Running ──────────────────────────────────────────────────────────────────

run: env
	$(PYTHON) run.py

run-dev: env
	$(PYTHON) run.py --dev

run-backend: env
	$(PYTHON) run.py --backend

run-model: env
	$(PYTHON) run.py --model

# ─── Lint / Format ────────────────────────────────────────────────────────────

lint:
	$(PYTHON) -m ruff check model/ backend/ --fix

format:
	$(PYTHON) -m ruff format model/ backend/

# ─── MCP Servers (standalone) ─────────────────────────────────────────────────

mcp-network:
	$(PYTHON) model/mcp_servers/network_tools_server.py

mcp-vuln:
	$(PYTHON) model/mcp_servers/vuln_scanner_server.py

mcp-system:
	$(PYTHON) model/mcp_servers/system_mapper_server.py

mcp-defense:
	$(PYTHON) model/mcp_servers/defense_tools_server.py

# ─── Clean ────────────────────────────────────────────────────────────────────

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
