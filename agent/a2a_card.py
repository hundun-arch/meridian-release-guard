"""Agent-to-Agent (A2A) Agent Card metadata builder.

Publishes a standard A2A discovery document at ``/.well-known/agent.json`` so
upstream orchestrators can inspect Meridian Release Guard's capabilities,
authentication mode, and supported governance skills.
"""

from __future__ import annotations

from typing import Any


def build_agent_card(base_url: str = "http://127.0.0.1:8080") -> dict[str, Any]:
    """Build an A2A-compliant Agent Card dictionary."""
    clean_base = base_url.rstrip("/")
    return {
        "name": "Meridian Release Guard",
        "description": (
            "Enterprise multi-agent system for release readiness evaluation, "
            "canary telemetry diagnostics, SRE error-budget burn analysis, "
            "policy compliance checks, and HITL-governed rollbacks."
        ),
        "version": "1.0.0",
        "url": f"{clean_base}/api/chat",
        "protocolVersion": "0.3.0",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": True,
            "humanInTheLoop": True,
        },
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["application/json", "text/markdown"],
        "authentication": {
            "schemes": ["Bearer"],
            "note": "In production Cloud Run / Vertex AI Agent Engine, enforce IAM OIDC tokens.",
        },
        "skills": [
            {
                "id": "canary-release-readiness",
                "name": "Canary Release Readiness & Diagnostics",
                "description": (
                    "Concurrently analyzes canary telemetry, SRE error-budget burn, "
                    "SBOM/DDL compliance, and incident runbooks."
                ),
                "tags": ["sre", "canary", "observability", "slo"],
            },
            {
                "id": "governed-canary-rollback",
                "name": "HITL-Governed Canary Rollback",
                "description": (
                    "Produces structured rollback proposals paused behind explicit "
                    "human operator confirmation tokens."
                ),
                "tags": ["hitl", "governance", "rollback", "safety"],
            },
            {
                "id": "redacted-stakeholder-advisory",
                "name": "PII-Redacted Incident Advisory Publishing",
                "description": (
                    "Drafts and publishes PII-scrubbed incident updates after "
                    "human operator sign-off."
                ),
                "tags": ["dlp", "pii-redaction", "incident-comms"],
            },
        ],
    }
