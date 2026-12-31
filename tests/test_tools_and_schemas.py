"""Unit tests for Tool & Interface Design (docstrings, naming, schemas, guided errors)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agent.schemas import CanaryTelemetryRequest, ManifestComplianceRequest
from agent.tools import (
    approve_remediation_plan,
    calculate_error_budget_burn,
    execute_production_canary_rollback,
    inspect_canary_telemetry_metrics,
    publish_stakeholder_status_update,
    recall_past_release_lessons,
    search_incident_runbooks,
    validate_release_manifest_compliance,
)


def test_all_tools_have_comprehensive_docstrings_and_descriptive_names() -> None:
    tools = [
        inspect_canary_telemetry_metrics,
        calculate_error_budget_burn,
        search_incident_runbooks,
        validate_release_manifest_compliance,
        execute_production_canary_rollback,
        publish_stakeholder_status_update,
        recall_past_release_lessons,
        approve_remediation_plan,
    ]
    for fn in tools:
        assert "_" in fn.__name__, f"Tool name '{fn.__name__}' should be descriptive snake_case"
        assert fn.__doc__ and len(fn.__doc__.strip()) >= 80
        assert "Args:" in fn.__doc__ and "Returns:" in fn.__doc__


def test_pydantic_schemas_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        CanaryTelemetryRequest(
            service_name="checkout-api",
            release_version="v4.12.0",
            unexpected_field="should-fail",  # type: ignore[call-arg]
        )
    with pytest.raises(ValidationError):
        ManifestComplianceRequest(
            service_name="checkout-api",
            release_version="bad-version",
            change_ticket_id="INVALID",
        )


def test_inspect_canary_telemetry_guided_error_handling() -> None:
    ok = inspect_canary_telemetry_metrics("checkout-api", "v4.12.0")
    assert ok["status"] == "ok"
    assert ok["health_verdict"] == "critical"
    assert ok["canary_error_rate_pct"] == 2.45

    missing_svc = inspect_canary_telemetry_metrics("nonexistent-svc", "v1.0.0")
    assert missing_svc["status"] == "error"
    assert missing_svc["error_code"] == "SERVICE_NOT_FOUND"
    assert "checkout-api" in missing_svc["valid_examples"]
    assert missing_svc["recovery_instructions"]

    bad_ver = inspect_canary_telemetry_metrics("checkout-api", "not-a-semver")
    assert bad_ver["status"] == "error"
    assert bad_ver["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert bad_ver["recovery_instructions"]


def test_error_budget_burn_and_compliance_rules() -> None:
    burn = calculate_error_budget_burn("checkout-api", observed_error_rate_pct=2.45, slo_target_pct=99.9)
    assert burn["status"] == "ok"
    assert burn["burn_rate_multiplier"] == 24.5
    assert burn["freeze_recommended"] is True
    assert burn["risk_level"] == "critical"

    blocked = validate_release_manifest_compliance(
        service_name="inventory-ledger",
        release_version="v2.8.1",
        change_ticket_id="CHG-20501",
        has_signed_sbom=False,
        canary_traffic_pct=30,
        database_migration_included=True,
    )
    assert blocked["gate_decision"] == "BLOCK"
    policy_ids = {v["policy_id"] for v in blocked["violations"]}
    assert {"POL-SBOM-01", "POL-CANARY-02", "POL-DDL-03"} <= policy_ids


def test_search_incident_runbooks_ranks_relevant_matches() -> None:
    res = search_incident_runbooks("5xx connection pool canary", service_name="checkout-api")
    assert res["status"] == "ok"
    assert res["total_matches"] >= 1
    assert res["matches"][0]["runbook_id"] == "RB-CHK-101"
    assert res["matches"][0]["rollback_required"] is True
