"""Integration tests for MCP server tools, FastAPI security headers, A2A card, and secrets."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent.config import AppSettings, SecretManagerClient
from main import web_app
from mcp_server.release_tools_mcp import (
    mcp_calculate_error_budget_burn,
    mcp_inspect_canary_telemetry,
    mcp_list_supported_services,
    mcp_search_incident_runbooks,
)


def test_mcp_server_read_only_tools() -> None:
    svcs = mcp_list_supported_services()
    assert svcs["status"] == "ok"
    assert "checkout-api" in svcs["services"]

    tel = mcp_inspect_canary_telemetry("checkout-api", "v4.12.0")
    assert tel["health_verdict"] == "critical"

    burn = mcp_calculate_error_budget_burn("checkout-api", 2.45)
    assert burn["freeze_recommended"] is True

    rbs = mcp_search_incident_runbooks("connection pool", "checkout-api")
    assert rbs["total_matches"] >= 1


def test_secret_manager_client_uses_env_and_never_hardcodes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MERIDIAN_TEST_SECRET", "ephemeral-ci-value")
    client = SecretManagerClient(AppSettings(ENABLE_SECRET_MANAGER=False))
    assert client.get_secret("meridian-test-secret") == "ephemeral-ci-value"
    assert client.get_secret("nonexistent-secret-xyz") is None
    with pytest.raises(RuntimeError):
        client.get_secret("nonexistent-secret-xyz", required=True)


def test_fastapi_security_headers_a2a_card_and_e2e_hitl_flow() -> None:
    client = TestClient(web_app)

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in health.headers["content-security-policy"]
    assert health.headers["cache-control"] == "no-store"

    card = client.get("/.well-known/agent.json")
    assert card.status_code == 200
    assert card.json()["name"] == "Meridian Release Guard"
    assert card.json()["capabilities"]["humanInTheLoop"] is True

    # Trigger critical canary assessment -> pauses behind HITL
    resp = client.post(
        "/api/chat",
        json={
            "message": "Evaluate checkout-api v4.12.0 canary and prepare rollback if critical.",
            "session_id": "api-test-001",
            "service_name": "checkout-api",
            "release_version": "v4.12.0",
            "change_ticket_id": "CHG-20418",
            "canary_traffic_pct": 10,
            "has_signed_sbom": True,
            "mode": "deterministic",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "ROLLBACK_PENDING_APPROVAL"
    approval_id = body["pending_approval"]["approval_id"]

    # Approve via HITL endpoint -> executes rollback
    dec = client.post(
        f"/api/approvals/{approval_id}/decide",
        json={
            "decision": "approve",
            "operator_id": "sre-oncall-lead",
            "reason": "Verified canary 5xx regression.",
        },
    )
    assert dec.status_code == 200
    assert dec.json()["status"] == "executed"
    assert dec.json()["execution_receipt"]["target_stable_version"] == "v4.11.4"

    obs = client.get("/api/observability")
    assert obs.status_code == 200
    assert len(obs.json()["spans"]) > 0
    assert len(obs.json()["intent_outcomes"]) > 0
