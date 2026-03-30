# CyberSec Expert Agents

> Multi-agent cybersecurity analysis platform powered by **Kimi 2.5** (Moonshot AI) and **LangGraph**.

### Agents

| Agent | Responsibility | MCP Tools |
|---|---|---|
| **Orchestrator** | Classify query, route to specialists | — |
| **System Analyst** | Architecture mapping, attack surface | network_tools, system_mapper |
| **Penetration Tester** | Exploit assessment, CVSS scoring | network_tools, vuln_scanner, system_mapper |
| **Bug Hunter** | OWASP Top 10, API security, logic flaws | vuln_scanner, network_tools |
| **Adaptive Defense** | Hardening recommendations, WAF rules, firewall configs | defense_tools, vuln_scanner |
| **Threat Intelligence** | MITRE ATT&CK mapping, IOC analysis, actor profiling | — (LLM knowledge) |
| **Incident Responder** | Active IR triage, containment, evidence preservation | defense_tools, network_tools |
| **Code Auditor** | SAST — injection, crypto flaws, hardcoded secrets | — (text analysis) |

### MCP Servers

| Server | Tools |
|---|---|
| `network_tools_server.py` | port_scan, dns_lookup, check_http_headers, check_cors_policy, check_robots_txt, trace_redirects |
| `vuln_scanner_server.py` | check_ssl_certificate, grade_security_headers, cve_search, detect_common_vulnerabilities, check_information_disclosure |
| `system_mapper_server.py` | detect_technologies, map_api_endpoints, identify_cloud_provider, enumerate_subdomains_passive, analyze_javascript_sources |
| `defense_tools_server.py` | generate_hardening_recommendations, create_incident_response_plan, generate_firewall_rules, analyze_log_patterns, assess_password_policy |

---

## Quick Start

### 1. Prerequisites

- Python 3.11+
- HuggingFace token 

### 2. Install

```bash
cd model
# Install dependencies (standard pip)
pip install -r requirements.txt
```

### 3. Configure within model directory

```bash
cp .env.dev.model
# Edit .env:

```

### 4. Run

```bash
# Start everything (backend :8000 + model server :8001)
python run.py

# Development mode (auto-reload on file changes)
python run.py --dev

# Start individual servers
python run.py --backend
python run.py --model
```

Open **http://localhost:8000** for the dashboard.
API docs: **http://localhost:8000/docs**

---

## API Reference

### `POST /api/analyse`

Full analysis (synchronous — returns when all agents finish).

```bash
curl -X POST http://localhost:8000/api/analyse \
  -H "Content-Type: application/json" \
  -d '{
    "query": "Analyse https://example.com for vulnerabilities",
    "specialists": ["system_analyst", "pentest", "bug_hunter"]
  }'
```

**Rate limit**: 10 requests / minute per IP.

### `WS /api/ws/analyse`

Streaming WebSocket — real-time agent events.

```javascript
const ws = new WebSocket("ws://localhost:8000/api/ws/analyse");
ws.onopen  = () => ws.send(JSON.stringify({ query: "Harden our nginx server" }));
ws.onmessage = (e) => console.log(JSON.parse(e.data));
// Events: classified · agent_complete · aggregated · report · done · error
```

---

## Project Structure

```
cybersecurity_expert_agents/
├── model/                        ← Main Python package (uv project)
│   ├── agents/
│   │   ├── orchestrator.py       ← Query classifier + router
│   │   ├── system_analyst.py     ← Architecture mapper
│   │   ├── pentest_agent.py      ← Vulnerability tester
│   │   ├── bug_hunter.py         ← OWASP bug finder
│   │   ├── adaptive_defense.py   ← Hardening advisor
│   │   ├── threat_intel.py       ← MITRE ATT&CK + IOC analyst
│   │   ├── incident_responder.py ← IR lead
│   │   ├── code_auditor.py       ← SAST reviewer
│   │   ├── aggregator.py         ← Findings merger + report generator
│   │   ├── base_agent.py         ← Kimi LLM singleton + tool loop
│   │   └── factory.py            ← Wires agents + MCP tools
│   ├── config/settings.py        ← Pydantic Settings (reads .env)
│   ├── graph/
│   │   ├── state.py              ← CyberSecState TypedDict
│   │   └── workflow.py           ← LangGraph StateGraph
│   ├── mcp_servers/
│   │   ├── network_tools_server.py
│   │   ├── vuln_scanner_server.py
│   │   ├── system_mapper_server.py
│   │   └── defense_tools_server.py
│   ├── main.py                   ← Model server (FastAPI + SlowAPI)
│   ├── _pathsetup.py             ← sys.path bootstrap helper
│   └── pyproject.toml
├── backend/
│   ├── main.py                   ← Backend API (FastAPI + SlowAPI)
│   ├── routes/analysis.py        ← POST /api/analyse + WS
│   ├── routes/health.py          ← GET /api/health
│   ├── models/schemas.py         ← Pydantic request/response schemas
│   └── middleware/rate_limiter.py
├── frontend/
│   ├── index.html                ← Dark-theme dashboard
│   ├── styles.css
│   └── app.js                    ← WebSocket client + live rendering
├── run.py                        ← Unified launcher (both servers)
├── Makefile
├── requirements.txt
└── .env.example
```

---

## Security Notice

This platform is for **authorised security testing only**. Always obtain explicit written permission before running assessments against any system. All included tools perform passive, read-only checks — they do not exploit vulnerabilities.