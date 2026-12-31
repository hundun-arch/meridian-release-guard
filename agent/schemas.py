"""Strict Pydantic v2 input/output schemas and guided error models.

Every tool in Meridian Release Guard validates its inputs against a closed
schema (``extra="forbid"``) and returns either a typed success model or a
``GuidedErrorResponse`` giving the LLM concrete recovery steps.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class EnvironmentName(StrEnum):
    """Supported synthetic deployment environments."""

    STAGING = "staging"
    CANARY = "canary"
    PRODUCTION = "production"


class RiskLevel(StrEnum):
    """Computed release risk classification."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class GuidedErrorResponse(BaseModel):
    """Structured error returned to the LLM with actionable recovery guidance.

    Instead of raising raw exceptions that interrupt the agent loop, tools return
    this contract so the LLM can self-correct arguments or choose a fallback tool.
    """

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(..., description="Machine-readable error category code.")
    message: str = Field(..., description="Concise explanation of why the call failed.")
    recovery_instructions: str = Field(
        ..., description="Actionable steps the agent should follow to recover."
    )
    valid_examples: list[str] = Field(
        default_factory=list,
        description="Valid argument values or example inputs the agent can retry with.",
    )
    suggested_next_tool: str | None = Field(
        default=None,
        description="Optional alternative tool to call for recovery.",
    )


class CanaryTelemetryRequest(BaseModel):
    """Input schema for ``inspect_canary_telemetry_metrics``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        ...,
        min_length=2,
        max_length=64,
        description="Synthetic microservice name (e.g., checkout-api, payment-router).",
    )
    release_version: str = Field(
        ...,
        pattern=r"^v\d+\.\d+\.\d+(-rc\d+)?$",
        description="Semantic release tag matching vMAJOR.MINOR.PATCH (e.g., v4.12.0).",
    )
    environment: EnvironmentName = Field(
        default=EnvironmentName.CANARY,
        description="Target deployment environment to inspect.",
    )


class CanaryTelemetryResult(BaseModel):
    """Structured telemetry snapshot comparing canary vs. baseline metrics."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service_name: str
    release_version: str
    environment: EnvironmentName
    baseline_error_rate_pct: float = Field(..., ge=0.0, le=100.0)
    canary_error_rate_pct: float = Field(..., ge=0.0, le=100.0)
    baseline_p99_latency_ms: float = Field(..., ge=0.0)
    canary_p99_latency_ms: float = Field(..., ge=0.0)
    cpu_saturation_pct: float = Field(..., ge=0.0, le=100.0)
    memory_saturation_pct: float = Field(..., ge=0.0, le=100.0)
    health_verdict: Literal["healthy", "degraded", "critical"]
    anomaly_summary: str
    observed_at_utc: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )


class ErrorBudgetBurnRequest(BaseModel):
    """Input schema for ``calculate_error_budget_burn``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(..., min_length=2, max_length=64)
    slo_target_pct: float = Field(
        default=99.9,
        gt=90.0,
        lt=100.0,
        description="Monthly availability SLO target percentage (e.g., 99.9).",
    )
    observed_error_rate_pct: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Current observed 5xx error percentage during the canary window.",
    )
    window_minutes: int = Field(
        default=60,
        ge=5,
        le=43200,
        description="Observation window duration in minutes.",
    )


class ErrorBudgetBurnResult(BaseModel):
    """Multi-window SRE error budget burn-rate evaluation output."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service_name: str
    slo_target_pct: float
    allowed_error_rate_pct: float
    observed_error_rate_pct: float
    burn_rate_multiplier: float = Field(
        ..., description="Ratio of observed error rate to SLO error budget rate."
    )
    hours_to_monthly_exhaustion: float | None = Field(
        default=None,
        description="Estimated hours until the 30-day error budget is 100% depleted.",
    )
    freeze_recommended: bool = Field(
        ..., description="True when burn rate exceeds SRE 6x/14.4x rollout freeze gates."
    )
    risk_level: RiskLevel
    recommendation: str


class RunbookSearchRequest(BaseModel):
    """Input schema for ``search_incident_runbooks``."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        ...,
        min_length=2,
        max_length=200,
        description="Keywords describing the failure symptom or service component.",
    )
    service_name: str | None = Field(
        default=None,
        max_length=64,
        description="Optional service filter to narrow runbook results.",
    )
    top_k: int = Field(default=3, ge=1, le=10)


class RunbookEntry(BaseModel):
    """Individual operational runbook hit."""

    model_config = ConfigDict(extra="forbid")

    runbook_id: str
    title: str
    service: str
    severity: Literal["sev1", "sev2", "sev3"]
    mitigation_steps: list[str]
    rollback_required: bool
    relevance_score: float = Field(..., ge=0.0, le=1.0)


class RunbookSearchResult(BaseModel):
    """Output schema for ``search_incident_runbooks``."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    query: str
    matches: list[RunbookEntry]
    total_matches: int


class ManifestComplianceRequest(BaseModel):
    """Input schema for ``validate_release_manifest_compliance``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(..., min_length=2, max_length=64)
    release_version: str = Field(..., pattern=r"^v\d+\.\d+\.\d+(-rc\d+)?$")
    has_signed_sbom: bool = Field(
        default=True, description="Whether build provenance & SBOM signature passed."
    )
    canary_traffic_pct: int = Field(
        default=10,
        ge=1,
        le=100,
        description="Requested canary traffic split percentage.",
    )
    change_ticket_id: str = Field(
        ...,
        pattern=r"^CHG-\d{4,6}$",
        description="Synthetic change ticket reference (e.g., CHG-20418).",
    )
    database_migration_included: bool = Field(
        default=False, description="True if release contains destructive schema DDL."
    )


class ComplianceViolation(BaseModel):
    """Single policy or security compliance violation."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    severity: Literal["warning", "blocking"]
    detail: str
    remediation: str


class ManifestComplianceResult(BaseModel):
    """Deterministic release gate compliance assessment."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service_name: str
    release_version: str
    change_ticket_id: str
    compliant: bool
    violations: list[ComplianceViolation]
    gate_decision: Literal["PASS", "PASS_WITH_WARNINGS", "BLOCK"]


class RollbackExecutionRequest(BaseModel):
    """Input schema for high-stakes HITL-gated ``execute_production_canary_rollback``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(..., min_length=2, max_length=64)
    from_version: str = Field(..., pattern=r"^v\d+\.\d+\.\d+(-rc\d+)?$")
    target_stable_version: str = Field(..., pattern=r"^v\d+\.\d+\.\d+$")
    reason: str = Field(..., min_length=10, max_length=500)
    change_ticket_id: str = Field(..., pattern=r"^CHG-\d{4,6}$")
    human_approval_token: str | None = Field(
        default=None,
        description="Explicit approval token issued by a human operator after reviewing risk.",
    )


class StakeholderAdvisoryRequest(BaseModel):
    """Input schema for high-stakes HITL-gated ``publish_stakeholder_status_update``."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., pattern=r"^INC-\d{4,6}$")
    channel: Literal["status-page", "engineering-ops", "executive-brief"]
    headline: str = Field(..., min_length=8, max_length=160)
    body: str = Field(..., min_length=20, max_length=2000)
    human_approval_token: str | None = Field(
        default=None,
        description="Explicit approval token required before publishing externally.",
    )


class HITLPendingResponse(BaseModel):
    """Explicit execution stop returned when a high-stakes tool requires human sign-off."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["awaiting_human_approval"] = "awaiting_human_approval"
    approval_id: str
    tool_name: str
    risk_level: RiskLevel
    summary: str
    sanitized_arguments: dict[str, Any]
    instructions: str


class RemediationPlanReport(BaseModel):
    """Structured final remediation plan evaluated by the self-eval critic loop."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    release_version: str
    risk_level: RiskLevel
    decision: Literal["PROMOTE", "HOLD", "ROLLBACK_PENDING_APPROVAL"]
    root_cause_hypotheses: list[str]
    ordered_mitigation_steps: list[str]
    hitl_actions_required: list[str]
    confidence_score: float = Field(..., ge=0.0, le=1.0)


class CriticEvaluationVerdict(BaseModel):
    """Self-evaluation critic output used inside ``LoopAgent``."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    quality_score: float = Field(..., ge=0.0, le=1.0)
    missing_elements: list[str] = Field(default_factory=list)
    feedback: str
