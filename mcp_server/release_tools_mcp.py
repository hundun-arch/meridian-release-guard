"""Model Context Protocol (MCP) stdio server exposing Meridian diagnostic tools.

Supports both ``mcp>=2.0`` (``MCPServer``) and ``mcp<2.0`` (``FastMCP``) cleanly.
All exposed tools are strictly read-only and validate inputs with Pydantic v2.
"""

from __future__ import annotations

from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerClass
except ImportError:  # pragma: no cover - compatibility for mcp v1
    from mcp.server.fastmcp import FastMCP as _MCPServerClass  # type: ignore[no-redef]

from agent.tools import (
    SUPPORTED_SERVICES,
    calculate_error_budget_burn,
    inspect_canary_telemetry_metrics,
    search_incident_runbooks,
)

mcp = _MCPServerClass(
    name="meridian-release-tools-mcp",
    instructions=(
        "Read-only Model Context Protocol server exposing Meridian Storefront "
        "canary telemetry, SRE error-budget burn, and incident runbook tools."
    ),
)


@mcp.tool()
def mcp_list_supported_services() -> dict[str, Any]:
    """Return all synthetic Meridian Storefront microservices tracked by telemetry."""
    return {
        "status": "ok",
        "services": SUPPORTED_SERVICES,
        "count": len(SUPPORTED_SERVICES),
    }


@mcp.tool()
def mcp_inspect_canary_telemetry(
    service_name: str,
    release_version: str,
    environment: str = "canary",
) -> dict[str, Any]:
    """Fetch canary vs. baseline metrics for a synthetic service over MCP."""
    return inspect_canary_telemetry_metrics(
        service_name=service_name,
        release_version=release_version,
        environment=environment,
    )


@mcp.tool()
def mcp_calculate_error_budget_burn(
    service_name: str,
    observed_error_rate_pct: float,
    slo_target_pct: float = 99.9,
) -> dict[str, Any]:
    """Calculate multi-window SRE error budget burn rate over MCP."""
    return calculate_error_budget_burn(
        service_name=service_name,
        observed_error_rate_pct=observed_error_rate_pct,
        slo_target_pct=slo_target_pct,
    )


@mcp.tool()
def mcp_search_incident_runbooks(
    query: str,
    service_name: str | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Search synthetic incident response runbooks over MCP."""
    return search_incident_runbooks(
        query=query,
        service_name=service_name,
        top_k=top_k,
    )


if __name__ == "__main__":  # pragma: no cover
    mcp.run()
