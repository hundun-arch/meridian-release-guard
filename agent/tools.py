"""Domain-specific ADK tools with strict Pydantic validation and guided errors.

All data in this module is 100% synthetic (fictional Meridian Storefront
microservices) so the repository is completely safe for public GitHub hosting.
Every tool:
1. Uses a clear, domain-specific name.
2. Includes a comprehensive Google-style docstring covering purpose, arguments,
   return payload, and recovery behavior.
3. Validates all inputs via strict Pydantic v2 models (``extra="forbid"``).
4. Returns structured ``GuidedErrorResponse`` objects instead of crashing.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from google.adk.tools import ToolContext
from pydantic import ValidationError

from agent.guardrails import SelfEvaluationGuard, get_hitl_gate
from agent.memory import get_memory_store
from agent.observability import get_pii_scrubber, traced_span
from agent.schemas import (
    CanaryTelemetryRequest,
    CanaryTelemetryResult,
    ComplianceViolation,
    EnvironmentName,
    ErrorBudgetBurnRequest,
    ErrorBudgetBurnResult,
    GuidedErrorResponse,
    ManifestComplianceRequest,
    ManifestComplianceResult,
    RiskLevel,
    RollbackExecutionRequest,
    RunbookEntry,
    RunbookSearchRequest,
    RunbookSearchResult,
    StakeholderAdvisoryRequest,
)

logger = logging.getLogger("meridian.tools")

# 100% Synthetic Telemetry Catalog for fictional Meridian Storefront services.
SYNTHETIC_TELEMETRY_DB: dict[tuple[str, str], dict[str, Any]] = {
    ("checkout-api", "v4.12.0"): {
        "baseline_error_rate_pct": 0.12,
        "canary_error_rate_pct": 2.45,
        "baseline_p99_latency_ms": 185.0,
        "canary_p99_latency_ms": 640.0,
        "cpu_saturation_pct": 88.4,
        "memory_saturation_pct": 79.2,
        "health_verdict": "critical",
        "anomaly_summary": (
            "Canary 5xx error rate jumped 20.4x (0.12% -> 2.45%) with P99 latency "
            "spiking to 640 ms due to connection pool exhaustion on payment retries."
        ),
    },
    ("checkout-api", "v4.11.4"): {
        "baseline_error_rate_pct": 0.12,
        "canary_error_rate_pct": 0.11,
        "baseline_p99_latency_ms": 185.0,
        "canary_p99_latency_ms": 179.0,
        "cpu_saturation_pct": 42.1,
        "memory_saturation_pct": 51.0,
        "health_verdict": "healthy",
        "anomaly_summary": "Stable baseline release; all SLO golden signals are within normal bounds.",
    },
    ("inventory-ledger", "v2.8.1"): {
        "baseline_error_rate_pct": 0.05,
        "canary_error_rate_pct": 0.06,
        "baseline_p99_latency_ms": 92.0,
        "canary_p99_latency_ms": 96.5,
        "cpu_saturation_pct": 38.0,
        "memory_saturation_pct": 49.5,
        "health_verdict": "healthy",
        "anomaly_summary": "Canary metrics closely track baseline with no latency or error regression.",
    },
    ("payment-router", "v3.5.0-rc1"): {
        "baseline_error_rate_pct": 0.08,
        "canary_error_rate_pct": 0.72,
        "baseline_p99_latency_ms": 210.0,
        "canary_p99_latency_ms": 420.0,
        "cpu_saturation_pct": 71.0,
        "memory_saturation_pct": 84.5,
        "health_verdict": "degraded",
        "anomaly_summary": (
            "Elevated 503 upstream timeout rate (0.72%) and 2x P99 latency under "
            "TLS session renegotiation bursts."
        ),
    },
    ("search-indexer", "v1.19.2"): {
        "baseline_error_rate_pct": 0.03,
        "canary_error_rate_pct": 0.04,
        "baseline_p99_latency_ms": 68.0,
        "canary_p99_latency_ms": 70.0,
        "cpu_saturation_pct": 46.2,
        "memory_saturation_pct": 55.0,
        "health_verdict": "healthy",
        "anomaly_summary": "Indexer canary is healthy with minor +2 ms P99 variance.",
    },
}

SYNTHETIC_RUNBOOKS: list[dict[str, Any]] = [
    {
        "runbook_id": "RB-CHK-101",
        "title": "Checkout API Canary 5xx Spike & Connection Pool Exhaustion",
        "service": "checkout-api",
        "severity": "sev1",
        "keywords": ["checkout-api", "5xx", "error", "connection pool", "latency", "canary", "rollback"],
        "rollback_required": True,
        "mitigation_steps": [
            "Freeze automated canary traffic progression immediately (keep split <= 10%).",
            "Verify downstream payment-router circuit breaker state and DB pool saturation.",
            "Initiate human-approved canary rollback to last known stable version (v4.11.4).",
            "Confirm 5xx error rate returns below 0.2% over two consecutive 5-minute windows.",
        ],
    },
    {
        "runbook_id": "RB-PAY-204",
        "title": "Payment Router Upstream 503 & TLS Session Renegotiation Degraded State",
        "service": "payment-router",
        "severity": "sev2",
        "keywords": ["payment-router", "503", "timeout", "tls", "latency", "degraded", "memory"],
        "rollback_required": False,
        "mitigation_steps": [
            "Hold canary promotion at current percentage; do not expand traffic.",
            "Enable HTTP/2 connection keep-alive pooling and check TLS session cache hit ratio.",
            "If 5xx exceeds 1.0% for 10 minutes, escalate to HITL canary rollback.",
        ],
    },
    {
        "runbook_id": "RB-INV-305",
        "title": "Inventory Ledger Safe Schema Migration & Canary Verification",
        "service": "inventory-ledger",
        "severity": "sev3",
        "keywords": ["inventory-ledger", "schema", "migration", "ddl", "compliance", "sbom"],
        "rollback_required": False,
        "mitigation_steps": [
            "Validate expand-and-contract backward-compatible schema migration before rollout.",
            "Ensure signed SBOM provenance and valid CHG ticket are attached.",
            "Promote canary in 10% -> 25% -> 50% -> 100% increments with 15-minute soak.",
        ],
    },
    {
        "runbook_id": "RB-GEN-900",
        "title": "SRE Multi-Window Error Budget Rollout Freeze Policy",
        "service": "platform",
        "severity": "sev1",
        "keywords": ["error budget", "burn rate", "slo", "freeze", "rollback", "14.4x", "6x"],
        "rollback_required": True,
        "mitigation_steps": [
            "When 1-hour burn rate >= 14.4x or 6-hour burn rate >= 6x, immediately freeze rollouts.",
            "Notify on-call incident commander and prepare HITL rollback request.",
            "Publish redacted status advisory once operator signs off.",
        ],
    },
]

SUPPORTED_SERVICES = sorted({svc for svc, _ in SYNTHETIC_TELEMETRY_DB})


def _validation_error_response(exc: ValidationError, suggested_tool: str | None = None) -> dict[str, Any]:
    """Convert Pydantic ValidationError into a guided recovery payload for the LLM."""
    details = "; ".join(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors())
    return GuidedErrorResponse(
        error_code="INVALID_TOOL_ARGUMENTS",
        message=f"Argument validation failed: {details}",
        recovery_instructions=(
            "Fix the invalid field(s) listed above using the exact expected format "
            "(e.g., semantic version 'v4.12.0', change ticket 'CHG-20418', incident 'INC-5012') "
            "and invoke the tool again."
        ),
        valid_examples=[
            "service_name='checkout-api', release_version='v4.12.0'",
            "change_ticket_id='CHG-20418'",
            "incident_id='INC-5012'",
        ],
        suggested_next_tool=suggested_tool,
    ).model_dump()


def inspect_canary_telemetry_metrics(
    service_name: str,
    release_version: str,
    environment: str = "canary",
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Inspect canary vs. baseline telemetry metrics for a Meridian Storefront service.

    Use this read-only diagnostic tool before recommending release promotion or
    rollback. Returns baseline and canary 5xx error rates, P99 latencies, CPU/RAM
    saturation, and an automated health verdict.

    Args:
        service_name: Synthetic microservice name (e.g., ``checkout-api``,
            ``inventory-ledger``, ``payment-router``, ``search-indexer``).
        release_version: Semantic release tag matching ``vMAJOR.MINOR.PATCH``
            with optional ``-rcN`` suffix (e.g., ``v4.12.0``).
        environment: Target environment (``staging``, ``canary``, or ``production``).
        tool_context: Optional ADK tool context for updating session state.

    Returns:
        A ``CanaryTelemetryResult`` dictionary on success, or a
        ``GuidedErrorResponse`` with valid service/version examples on error.
    """
    with traced_span(
        "tool.inspect_canary_telemetry_metrics",
        {"service.name": service_name, "release.version": release_version},
    ):
        try:
            req = CanaryTelemetryRequest(
                service_name=service_name.strip().lower(),
                release_version=release_version.strip(),
                environment=EnvironmentName(environment.strip().lower()),
            )
        except (ValidationError, ValueError) as exc:
            if isinstance(exc, ValidationError):
                return _validation_error_response(exc)
            return GuidedErrorResponse(
                error_code="INVALID_ENVIRONMENT",
                message=f"Unsupported environment '{environment}'.",
                recovery_instructions="Pass one of: 'staging', 'canary', or 'production'.",
                valid_examples=["canary", "staging", "production"],
            ).model_dump()

        snapshot = SYNTHETIC_TELEMETRY_DB.get((req.service_name, req.release_version))
        if snapshot is None:
            available_for_svc = [
                ver for svc, ver in SYNTHETIC_TELEMETRY_DB if svc == req.service_name
            ]
            if available_for_svc:
                return GuidedErrorResponse(
                    error_code="RELEASE_VERSION_NOT_FOUND",
                    message=(
                        f"No telemetry found for service '{req.service_name}' "
                        f"at release '{req.release_version}'."
                    ),
                    recovery_instructions=(
                        f"Retry inspect_canary_telemetry_metrics with one of the active "
                        f"versions for '{req.service_name}': {', '.join(available_for_svc)}."
                    ),
                    valid_examples=[f"{req.service_name}@{v}" for v in available_for_svc],
                ).model_dump()
            return GuidedErrorResponse(
                error_code="SERVICE_NOT_FOUND",
                message=f"Unknown service '{req.service_name}'.",
                recovery_instructions=(
                    "Select a valid Meridian Storefront service name from valid_examples "
                    "and re-invoke inspect_canary_telemetry_metrics."
                ),
                valid_examples=SUPPORTED_SERVICES,
                suggested_next_tool="search_incident_runbooks",
            ).model_dump()

        if tool_context is not None:
            tool_context.state["active_service_name"] = req.service_name
            tool_context.state["active_release_version"] = req.release_version

        result = CanaryTelemetryResult(
            service_name=req.service_name,
            release_version=req.release_version,
            environment=req.environment,
            **snapshot,
        )
        return result.model_dump(mode="json")


def calculate_error_budget_burn(
    service_name: str,
    observed_error_rate_pct: float,
    slo_target_pct: float = 99.9,
    window_minutes: int = 60,
) -> dict[str, Any]:
    """Calculate SRE multi-window error-budget burn rate and rollout freeze risk.

    Applies standard SRE burn-rate thresholds (6x fast warning, 14.4x critical
    freeze) against a 30-day (720-hour) availability SLO error budget.

    Args:
        service_name: Name of the microservice under evaluation.
        observed_error_rate_pct: Current 5xx error percentage (0.0 to 100.0).
        slo_target_pct: Monthly availability SLO target percentage (default 99.9).
        window_minutes: Observation window in minutes (default 60).

    Returns:
        An ``ErrorBudgetBurnResult`` dict with burn multiplier, hours to
        exhaustion, freeze flag, and recommendation, or ``GuidedErrorResponse``.
    """
    with traced_span(
        "tool.calculate_error_budget_burn",
        {"service.name": service_name, "error.rate_pct": observed_error_rate_pct},
    ):
        try:
            req = ErrorBudgetBurnRequest(
                service_name=service_name.strip().lower(),
                slo_target_pct=slo_target_pct,
                observed_error_rate_pct=observed_error_rate_pct,
                window_minutes=window_minutes,
            )
        except ValidationError as exc:
            return _validation_error_response(exc)

        allowed_error_pct = round(100.0 - req.slo_target_pct, 6)
        burn_multiplier = round(req.observed_error_rate_pct / allowed_error_pct, 2)
        hours_to_exhaustion = (
            round(720.0 / burn_multiplier, 2) if burn_multiplier > 0 else None
        )

        if burn_multiplier >= 14.4:
            risk = RiskLevel.CRITICAL
            freeze = True
            recommendation = (
                f"CRITICAL: {burn_multiplier}x burn rate exceeds 14.4x 1h SRE gate "
                f"(exhausts 30-day budget in {hours_to_exhaustion}h). Freeze rollout "
                "and initiate HITL canary rollback."
            )
        elif burn_multiplier >= 6.0:
            risk = RiskLevel.HIGH
            freeze = True
            recommendation = (
                f"HIGH: {burn_multiplier}x burn rate exceeds 6x SRE gate. Hold canary "
                "promotion and inspect matching incident runbooks."
            )
        elif burn_multiplier >= 2.0:
            risk = RiskLevel.MEDIUM
            freeze = False
            recommendation = (
                f"MEDIUM: {burn_multiplier}x burn rate is elevated. Extend canary soak "
                "window before increasing traffic."
            )
        else:
            risk = RiskLevel.LOW
            freeze = False
            recommendation = (
                f"LOW: {burn_multiplier}x burn rate is within healthy SLO tolerance."
            )

        return ErrorBudgetBurnResult(
            service_name=req.service_name,
            slo_target_pct=req.slo_target_pct,
            allowed_error_rate_pct=allowed_error_pct,
            observed_error_rate_pct=req.observed_error_rate_pct,
            burn_rate_multiplier=burn_multiplier,
            hours_to_monthly_exhaustion=hours_to_exhaustion,
            freeze_recommended=freeze,
            risk_level=risk,
            recommendation=recommendation,
        ).model_dump(mode="json")


def search_incident_runbooks(
    query: str,
    service_name: str | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Search Meridian Storefront incident response runbooks by symptom or service.

    Args:
        query: Free-text symptom keywords (e.g., ``5xx connection pool canary``).
        service_name: Optional microservice filter (e.g., ``checkout-api``).
        top_k: Maximum number of matching runbooks to return (1 to 10).

    Returns:
        A ``RunbookSearchResult`` dictionary ranked by lexical overlap, or a
        ``GuidedErrorResponse`` when inputs fail validation.
    """
    with traced_span(
        "tool.search_incident_runbooks",
        {"runbook.service_filter": service_name or "all", "runbook.top_k": top_k},
    ):
        try:
            req = RunbookSearchRequest(
                query=query.strip(),
                service_name=service_name.strip().lower() if service_name else None,
                top_k=top_k,
            )
        except ValidationError as exc:
            return _validation_error_response(exc)

        query_terms = {tok for tok in req.query.lower().split() if len(tok) >= 2}
        scored: list[tuple[float, dict[str, Any]]] = []
        for rb in SYNTHETIC_RUNBOOKS:
            if req.service_name and rb["service"] not in {req.service_name, "platform"}:
                continue
            corpus = " ".join([rb["title"], rb["service"], *rb["keywords"], *rb["mitigation_steps"]]).lower()
            hits = sum(1 for term in query_terms if term in corpus)
            if hits > 0 or (req.service_name and rb["service"] == req.service_name):
                score = round(min(1.0, (hits + (1 if rb["service"] == req.service_name else 0)) / max(1, len(query_terms))), 2)
                scored.append((score, rb))

        scored.sort(key=lambda item: item[0], reverse=True)
        entries = [
            RunbookEntry(
                runbook_id=rb["runbook_id"],
                title=rb["title"],
                service=rb["service"],
                severity=rb["severity"],
                mitigation_steps=rb["mitigation_steps"],
                rollback_required=rb["rollback_required"],
                relevance_score=score,
            )
            for score, rb in scored[: req.top_k]
        ]
        return RunbookSearchResult(
            query=req.query,
            matches=entries,
            total_matches=len(entries),
        ).model_dump(mode="json")


def validate_release_manifest_compliance(
    service_name: str,
    release_version: str,
    change_ticket_id: str,
    has_signed_sbom: bool = True,
    canary_traffic_pct: int = 10,
    database_migration_included: bool = False,
) -> dict[str, Any]:
    """Validate a release manifest against Meridian enterprise governance policies.

    Enforces deterministic policy gates:
    - ``POL-SBOM-01`` (blocking): Artifact must carry a verified signed SBOM.
    - ``POL-CANARY-02`` (blocking): Initial canary split must not exceed 25%.
    - ``POL-DDL-03`` (blocking): Releases with schema DDL must cap canary <= 10%.
    - ``POL-RC-04`` (warning): Release candidates (``-rc``) require extra soak review.

    Args:
        service_name: Target synthetic microservice name.
        release_version: Semantic version tag (e.g., ``v4.12.0``).
        change_ticket_id: Change ticket ID matching ``CHG-NNNNN``.
        has_signed_sbom: Whether SBOM/SLSA provenance check passed.
        canary_traffic_pct: Requested canary traffic percentage (1-100).
        database_migration_included: True if release includes schema DDL changes.

    Returns:
        A ``ManifestComplianceResult`` dict with gate decision (``PASS``,
        ``PASS_WITH_WARNINGS``, or ``BLOCK``) and itemized violations.
    """
    with traced_span(
        "tool.validate_release_manifest_compliance",
        {"service.name": service_name, "release.version": release_version},
    ):
        try:
            req = ManifestComplianceRequest(
                service_name=service_name.strip().lower(),
                release_version=release_version.strip(),
                change_ticket_id=change_ticket_id.strip().upper(),
                has_signed_sbom=has_signed_sbom,
                canary_traffic_pct=canary_traffic_pct,
                database_migration_included=database_migration_included,
            )
        except ValidationError as exc:
            return _validation_error_response(exc)

        violations: list[ComplianceViolation] = []
        if not req.has_signed_sbom:
            violations.append(
                ComplianceViolation(
                    policy_id="POL-SBOM-01",
                    severity="blocking",
                    detail="Container image lacks a cryptographically signed SBOM attestation.",
                    remediation="Re-run the CI build pipeline with provenance signing enabled.",
                )
            )
        if req.canary_traffic_pct > 25:
            violations.append(
                ComplianceViolation(
                    policy_id="POL-CANARY-02",
                    severity="blocking",
                    detail=f"Canary traffic split {req.canary_traffic_pct}% exceeds 25% blast-radius cap.",
                    remediation="Reduce initial canary_traffic_pct to 10% (max 25%).",
                )
            )
        if req.database_migration_included and req.canary_traffic_pct > 10:
            violations.append(
                ComplianceViolation(
                    policy_id="POL-DDL-03",
                    severity="blocking",
                    detail="Releases with database schema DDL must not exceed 10% canary exposure.",
                    remediation="Cap canary_traffic_pct at <= 10% and verify backward-compatible expand/contract DDL.",
                )
            )
        if "-rc" in req.release_version:
            violations.append(
                ComplianceViolation(
                    policy_id="POL-RC-04",
                    severity="warning",
                    detail=f"Pre-release tag '{req.release_version}' requires extended 30-minute soak observation.",
                    remediation="Promote to GA tag after soak verification completes cleanly.",
                )
            )

        has_blocking = any(v.severity == "blocking" for v in violations)
        gate_decision = (
            "BLOCK"
            if has_blocking
            else ("PASS_WITH_WARNINGS" if violations else "PASS")
        )
        return ManifestComplianceResult(
            service_name=req.service_name,
            release_version=req.release_version,
            change_ticket_id=req.change_ticket_id,
            compliant=not has_blocking,
            violations=violations,
            gate_decision=gate_decision,
        ).model_dump(mode="json")


def execute_production_canary_rollback(
    service_name: str,
    from_version: str,
    target_stable_version: str,
    reason: str,
    change_ticket_id: str,
    human_approval_token: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Execute a HIGH-STAKES production canary rollback (HITL-gated).

    This mutating tool shifts 100% of traffic from a degraded canary revision
    back to the verified stable release. It MUST ONLY execute after an explicit
    human operator approval token is verified (either by ``SecurityGuardrailPlugin``
    or direct HITL gate validation).

    Args:
        service_name: Target synthetic microservice name.
        from_version: Currently deployed degraded canary version (e.g., ``v4.12.0``).
        target_stable_version: Verified stable rollback target (e.g., ``v4.11.4``).
        reason: Concise operational justification for the rollback.
        change_ticket_id: Linked change ticket ID (e.g., ``CHG-20418``).
        human_approval_token: Single-use approval token issued after operator sign-off.
        tool_context: Optional ADK tool context for native confirmation checks.

    Returns:
        Execution receipt dict when authorized, ``HITLPendingResponse`` if
        human confirmation is still required, or ``GuidedErrorResponse`` on invalid input.
    """
    with traced_span(
        "tool.execute_production_canary_rollback",
        {"service.name": service_name, "hitl.required": True},
    ):
        try:
            req = RollbackExecutionRequest(
                service_name=service_name.strip().lower(),
                from_version=from_version.strip(),
                target_stable_version=target_stable_version.strip(),
                reason=get_pii_scrubber().scrub_text(reason.strip()),
                change_ticket_id=change_ticket_id.strip().upper(),
                human_approval_token=human_approval_token,
            )
        except ValidationError as exc:
            return _validation_error_response(exc)

        # Defense-in-depth HITL check when invoked directly outside the ADK plugin.
        adk_confirmed = bool(
            tool_context and tool_context.tool_confirmation and tool_context.tool_confirmation.confirmed
        )
        gate = get_hitl_gate()
        if tool_context is None and not adk_confirmed:
            if not gate.consume_token(req.human_approval_token, "execute_production_canary_rollback"):
                return gate.create_request(
                    tool_name="execute_production_canary_rollback",
                    tool_args=req.model_dump(exclude={"human_approval_token"}),
                    risk_level=RiskLevel.CRITICAL,
                    summary=(
                        f"Approve rollback of {req.service_name} from {req.from_version} "
                        f"to {req.target_stable_version} ({req.change_ticket_id})."
                    ),
                ).model_dump(mode="json")

        logger.info(
            "Executed human-approved synthetic canary rollback",
            extra={
                "event_type": "rollback_executed",
                "service_name": req.service_name,
                "from_version": req.from_version,
                "target_stable_version": req.target_stable_version,
                "change_ticket_id": req.change_ticket_id,
            },
        )
        return {
            "status": "executed",
            "action": "canary_rollback",
            "service_name": req.service_name,
            "from_version": req.from_version,
            "target_stable_version": req.target_stable_version,
            "change_ticket_id": req.change_ticket_id,
            "traffic_shifted_to_stable_pct": 100,
            "reason": req.reason,
            "executed_at_utc": datetime.now(UTC).isoformat(),
            "message": (
                f"Rollback completed cleanly: {req.service_name} traffic restored to "
                f"{req.target_stable_version} (100%)."
            ),
        }


def publish_stakeholder_status_update(
    incident_id: str,
    channel: str,
    headline: str,
    body: str,
    human_approval_token: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Publish a PII-scrubbed stakeholder incident advisory (HIGH-STAKES HITL-gated).

    Scrubs all personal information and tokens before publication and halts for
    explicit human operator confirmation before dispatching to external or
    executive communication channels.

    Args:
        incident_id: Synthetic incident reference matching ``INC-NNNNN``.
        channel: Destination channel (``status-page``, ``engineering-ops``, or ``executive-brief``).
        headline: Short advisory title (8-160 characters).
        body: Detailed redacted advisory message (20-2000 characters).
        human_approval_token: Single-use approval token issued after operator review.
        tool_context: Optional ADK tool context.

    Returns:
        Publication receipt dict when authorized, ``HITLPendingResponse`` if
        awaiting approval, or ``GuidedErrorResponse`` on invalid input.
    """
    with traced_span(
        "tool.publish_stakeholder_status_update",
        {"incident.id": incident_id, "channel": channel, "hitl.required": True},
    ):
        scrubber = get_pii_scrubber()
        try:
            req = StakeholderAdvisoryRequest(
                incident_id=incident_id.strip().upper(),
                channel=channel.strip().lower(),  # type: ignore[arg-type]
                headline=scrubber.scrub_text(headline.strip()),
                body=scrubber.scrub_text(body.strip()),
                human_approval_token=human_approval_token,
            )
        except ValidationError as exc:
            return _validation_error_response(exc)

        adk_confirmed = bool(
            tool_context and tool_context.tool_confirmation and tool_context.tool_confirmation.confirmed
        )
        gate = get_hitl_gate()
        if tool_context is None and not adk_confirmed:
            if not gate.consume_token(req.human_approval_token, "publish_stakeholder_status_update"):
                return gate.create_request(
                    tool_name="publish_stakeholder_status_update",
                    tool_args=req.model_dump(exclude={"human_approval_token"}),
                    risk_level=RiskLevel.HIGH,
                    summary=(
                        f"Approve publishing {req.incident_id} advisory to '{req.channel}': "
                        f"{req.headline}"
                    ),
                ).model_dump(mode="json")

        return {
            "status": "executed",
            "action": "stakeholder_advisory_published",
            "incident_id": req.incident_id,
            "channel": req.channel,
            "headline": req.headline,
            "body": req.body,
            "pii_redacted": True,
            "published_at_utc": datetime.now(UTC).isoformat(),
            "message": f"Redacted advisory published to {req.channel} for {req.incident_id}.",
        }


async def recall_past_release_lessons(
    query: str,
    service_name: str | None = None,
    limit: int = 3,
) -> dict[str, Any]:
    """Query the persistent async SQLite FTS5 memory store for historical lessons.

    Args:
        query: Keywords describing the release issue or service.
        service_name: Optional service filter to narrow historical lessons.
        limit: Maximum number of records to return (1-10).

    Returns:
        Dictionary containing matched scrubbed historical lessons.
    """
    bounded_limit = max(1, min(10, limit))
    store = get_memory_store()
    records = await store.search_lessons(
        query=query,
        service_name=service_name.strip().lower() if service_name else None,
        limit=bounded_limit,
    )
    return {
        "status": "ok",
        "query": query,
        "count": len(records),
        "lessons": [
            {
                "memory_id": r.memory_id,
                "service_name": r.service_name,
                "category": r.category,
                "summary": r.summary,
                "created_at_utc": r.created_at_utc,
            }
            for r in records
        ],
    }


def approve_remediation_plan(
    remediation_draft: str,
    burn_rate_multiplier: float = 0.0,
    compliance_blocked: bool = False,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Run deterministic self-evaluation and exit the refinement loop when quality passes.

    Called by ``remediation_quality_critic`` inside ``LoopAgent``. When the
    draft satisfies all policy, metric, and PII-safety checks, sets
    ``tool_context.actions.escalate = True`` to terminate the refinement loop.

    Args:
        remediation_draft: Full text of the drafted remediation plan.
        burn_rate_multiplier: Observed error-budget burn rate multiplier.
        compliance_blocked: True if any blocking compliance violation was found.
        tool_context: ADK ``ToolContext`` used to escalate out of ``LoopAgent``.

    Returns:
        ``CriticEvaluationVerdict`` dictionary with pass/fail status and score.
    """
    evaluator = SelfEvaluationGuard(get_pii_scrubber())
    verdict = evaluator.evaluate_draft(
        remediation_draft,
        burn_rate_multiplier=burn_rate_multiplier,
        compliance_blocked=compliance_blocked,
    )
    if verdict.passed and tool_context is not None:
        tool_context.actions.escalate = True
    return verdict.model_dump(mode="json")
