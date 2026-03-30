"""
Agent Factory — assembles all agent nodes with their MCP tools
and returns a dict suitable for graph/workflow.py::build_workflow().
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# MCP server configurations
# ─────────────────────────────────────────────────────────────────────────────

MCP_SERVER_DIR = Path(__file__).parent.parent / "mcp_servers"

MCP_SERVERS_CONFIG = {
    "network_tools": {
        "command": sys.executable,
        "args": [str(MCP_SERVER_DIR / "network_tools_server.py")],
        "transport": "stdio",
    },
    "vuln_scanner": {
        "command": sys.executable,
        "args": [str(MCP_SERVER_DIR / "vuln_scanner_server.py")],
        "transport": "stdio",
    },
    "system_mapper": {
        "command": sys.executable,
        "args": [str(MCP_SERVER_DIR / "system_mapper_server.py")],
        "transport": "stdio",
    },
    "defense_tools": {
        "command": sys.executable,
        "args": [str(MCP_SERVER_DIR / "defense_tools_server.py")],
        "transport": "stdio",
    },
}

# Which tools go to which specialist
TOOL_ROUTING = {
    "system_analyst":    ["network_tools", "system_mapper"],
    "pentest":           ["network_tools", "vuln_scanner", "system_mapper"],
    "bug_hunter":        ["vuln_scanner", "network_tools"],
    "adaptive_defense":  ["defense_tools", "vuln_scanner"],
    "threat_intel":      [],  # uses LLM knowledge; no tools needed
    "incident_responder":["defense_tools", "network_tools"],
    "code_auditor":      [],  # operates on provided code text
}


# ─────────────────────────────────────────────────────────────────────────────
# Tool loading
# ─────────────────────────────────────────────────────────────────────────────

async def _load_tools_from_mcp(servers: Dict[str, Any]) -> Dict[str, List[Any]]:
    """
    Connect to MCP servers and load tools.
    Returns dict: server_name → list of LangChain-compatible tools.
    Falls back to empty lists on connection failure (graceful degradation).
    """
    try:
        from langchain_mcp_adapters.client import MultiServerMCPClient
    except ImportError:
        logger.warning(
            "langchain-mcp-adapters not installed. "
            "Agents will use LLM knowledge only (no MCP tools). "
            "Install with: pip install langchain-mcp-adapters"
        )
        return {name: [] for name in servers}

    tools_by_server: Dict[str, List[Any]] = {}
    try:
        client = MultiServerMCPClient(servers)
        await client.__aenter__()
        all_tools = client.get_tools()

        # Group tools by the server they belong to
        # MultiServerMCPClient prefixes tool names with server name
        for tool in all_tools:
            server_name = getattr(tool, "_server_name", None)
            if server_name is None:
                # Try to infer from tool name
                for sname in servers:
                    sname_clean = sname.replace("_", "")
                    if sname_clean in tool.name.lower().replace("_", ""):
                        server_name = sname
                        break
                else:
                    server_name = "network_tools"  # default bucket
            tools_by_server.setdefault(server_name, []).append(tool)

        logger.info(
            "Loaded MCP tools: %s",
            {k: len(v) for k, v in tools_by_server.items()}
        )
        # Store client reference for cleanup
        tools_by_server["__mcp_client__"] = client
    except Exception as exc:
        logger.warning("MCP tool loading failed: %s — using empty tool sets", exc)
        tools_by_server = {name: [] for name in servers}

    return tools_by_server


def _get_tools_for_specialist(
    specialist: str,
    tools_by_server: Dict[str, List[Any]],
) -> List[Any]:
    server_names = TOOL_ROUTING.get(specialist, [])
    tools: List[Any] = []
    for sname in server_names:
        tools.extend(tools_by_server.get(sname, []))
    return tools


# ─────────────────────────────────────────────────────────────────────────────
# Public factory
# ─────────────────────────────────────────────────────────────────────────────

async def build_all_agent_nodes() -> Dict[str, Any]:
    """
    Build all LangGraph-compatible agent node callables.
    Returns dict: node_name → async callable.
    """
    from .orchestrator import build_orchestrator_node
    from .system_analyst import build_system_analyst_node
    from .pentest_agent import build_pentest_node
    from .bug_hunter import build_bug_hunter_node
    from .adaptive_defense import build_adaptive_defense_node
    from .threat_intel import build_threat_intel_node
    from .incident_responder import build_incident_responder_node
    from .code_auditor import build_code_auditor_node
    from .aggregator import build_aggregator_node, build_report_generator_node

    # Load MCP tools
    tools_by_server = await _load_tools_from_mcp(MCP_SERVERS_CONFIG)

    def tools(specialist: str) -> List[Any]:
        return _get_tools_for_specialist(specialist, tools_by_server)

    nodes = {
        "orchestrator":       build_orchestrator_node(),
        "system_analyst":     build_system_analyst_node(tools("system_analyst")),
        "pentest":            build_pentest_node(tools("pentest")),
        "bug_hunter":         build_bug_hunter_node(tools("bug_hunter")),
        "adaptive_defense":   build_adaptive_defense_node(tools("adaptive_defense")),
        "threat_intel":       build_threat_intel_node(tools("threat_intel")),
        "incident_responder": build_incident_responder_node(tools("incident_responder")),
        "code_auditor":       build_code_auditor_node(tools("code_auditor")),
        "aggregator":         build_aggregator_node(),
        "report_generator":   build_report_generator_node(),
        "__mcp_client__":     tools_by_server.get("__mcp_client__"),
    }
    return nodes
