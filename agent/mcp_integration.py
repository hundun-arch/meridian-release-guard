"""ADK Model Context Protocol (MCP) toolset integration.

Connects ADK agents to the local ``mcp_server/release_tools_mcp.py`` stdio MCP
server via ``McpToolset`` and ``StdioConnectionParams`` so deterministic
telemetry and runbook tools can be discovered over standard MCP JSON-RPC.
"""

from __future__ import annotations

import sys
from pathlib import Path

from google.adk.tools.mcp_tool import McpToolset, StdioConnectionParams
from mcp.client.stdio import StdioServerParameters

REPO_ROOT = Path(__file__).resolve().parent.parent


def build_release_mcp_toolset(timeout_seconds: float = 15.0) -> McpToolset:
    """Create an ADK ``McpToolset`` bound to the Meridian stdio MCP server.

    Args:
        timeout_seconds: Connection and tool discovery timeout in seconds.

    Returns:
        Configured ``McpToolset`` instance filtered to approved read-only tools.
    """
    server_script = REPO_ROOT / "mcp_server" / "release_tools_mcp.py"
    connection_params = StdioConnectionParams(
        server_params=StdioServerParameters(
            command=sys.executable,
            args=[str(server_script)],
        ),
        timeout=timeout_seconds,
    )
    return McpToolset(
        connection_params=connection_params,
        tool_filter=[
            "mcp_list_supported_services",
            "mcp_inspect_canary_telemetry",
            "mcp_search_incident_runbooks",
        ],
    )
