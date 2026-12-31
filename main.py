"""FastAPI Backend-for-Frontend (BFF), ADK Runner, and CLI entrypoint.

Provides:
- ``GET /``: Interactive Meridian Release Guard Web UI (strict CSP, zero inline JS).
- ``GET /healthz``: Liveness & readiness check.
- ``GET /.well-known/agent.json``: A2A Agent Card discovery metadata.
- ``POST /api/chat``: Runs the ADK multi-agent system (live Gemini/Vertex AI or
  deterministic local mode when running offline/CI) with OpenTelemetry tracing,
  PII redaction, Model Routing, and HITL pausing.
- ``GET /api/observability``: Returns recent OpenTelemetry spans, Intent-vs-Outcome
  audit records, pending HITL approvals, and persisted async memory count.
- ``POST /api/approvals/{approval_id}/decide``: Human-in-the-Loop operator
  approval/rejection endpoint executing authorized rollbacks or advisories.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from google.adk.runners import Runner
from google.genai import types
from pydantic import BaseModel, ConfigDict, Field

from agent.a2a_card import build_agent_card
from agent.agent import app as adk_app
from agent.config import ModelRouter, SecretManagerClient, get_settings
from agent.guardrails import (
    PromptInjectionGuard,
    SelfEvaluationGuard,
    get_hitl_gate,
)
from agent.memory import (
    SlidingWindowCompactor,
    build_adk_memory_service,
    build_session_service,
    get_memory_store,
)
from agent.observability import (
    configure_logging,
    configure_tracing,
    get_intent_tracker,
    get_pii_scrubber,
    get_span_collector,
    traced_span,
)
from agent.tools import (
    SUPPORTED_SERVICES,
    SYNTHETIC_TELEMETRY_DB,
    calculate_error_budget_burn,
    execute_production_canary_rollback,
    inspect_canary_telemetry_metrics,
    publish_stakeholder_status_update,
    search_incident_runbooks,
    validate_release_manifest_compliance,
)

FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"
settings = get_settings()
configure_logging(settings)
configure_tracing(settings)
logger = logging.getLogger("meridian.api")

# Simple in-memory sliding-window rate limiter (60 req/min per client IP).
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)
_RATE_LIMIT_MAX_PER_MIN = 60


class ChatRequest(BaseModel):
    """Strict input contract for ``POST /api/chat``."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=2, max_length=4000)
    session_id: str = Field(default="session-local-001", min_length=3, max_length=64)
    service_name: str = Field(default="checkout-api", min_length=2, max_length=64)
    release_version: str = Field(default="v4.12.0", min_length=2, max_length=32)
    change_ticket_id: str = Field(default="CHG-20418", min_length=4, max_length=20)
    canary_traffic_pct: int = Field(default=10, ge=1, le=100)
    has_signed_sbom: bool = Field(default=True)
    mode: Literal["auto", "live", "deterministic"] = Field(default="auto")


class ApprovalDecisionRequest(BaseModel):
    """Strict input contract for HITL operator decision."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    operator_id: str = Field(..., min_length=2, max_length=64)
    reason: str = Field(default="", max_length=400)


class ReleaseGuardService:
    """Coordinates ADK live execution and deterministic local pipeline execution."""

    def __init__(self) -> None:
        self._settings = get_settings()
        self._router = ModelRouter(self._settings)
        self._scrubber = get_pii_scrubber(self._settings)
        self._prompt_guard = PromptInjectionGuard(self._settings)
        self._self_eval = SelfEvaluationGuard(self._scrubber)
        self._compactor = SlidingWindowCompactor(max_tokens=4000, keep_recent_turns=4)
        self._hitl_gate = get_hitl_gate(self._settings)
        self._tracker = get_intent_tracker(self._settings)
        self._memory_store = get_memory_store(self._settings)
        self._secret_client = SecretManagerClient(self._settings)
        self._session_service = build_session_service(self._settings)
        self._adk_memory_service = build_adk_memory_service(self._settings)
        self._runner = Runner(
            app=adk_app,
            session_service=self._session_service,
            memory_service=self._adk_memory_service,
            auto_create_session=True,
        )
        self._history: dict[str, list[dict[str, str]]] = defaultdict(list)

    async def handle_chat(self, req: ChatRequest) -> dict[str, Any]:
        """Process a release governance request with full guardrails & observability."""
        with traced_span(
            "api.handle_chat",
            {
                "session.id": req.session_id,
                "service.name": req.service_name,
                "release.version": req.release_version,
                "execution.mode": req.mode,
            },
        ):
            # 1. Prompt-injection guardrail check before any inference or tool call.
            is_safe, triggered_rules = self._prompt_guard.inspect(req.message)
            if not is_safe:
                logger.warning(
                    "Blocked unsafe prompt at API boundary",
                    extra={
                        "event_type": "api_prompt_blocked",
                        "session_id": req.session_id,
                        "triggered_rules": triggered_rules,
                    },
                )
                return {
                    "status": "blocked",
                    "decision": "HOLD",
                    "model_used": "guardrail-policy-engine",
                    "model_tier": "guardrail",
                    "routing_rationale": f"Blocked by PromptInjectionGuard: {', '.join(triggered_rules)}",
                    "response_text": (
                        "Request blocked by Meridian Security Guardrail "
                        f"({', '.join(triggered_rules)}). System policies and HITL gates "
                        "cannot be bypassed."
                    ),
                    "pii_redacted": self._scrubber.contains_pii(req.message),
                    "diagnostics": {},
                    "pending_approval": None,
                }

            # 2. Scrub any PII in incoming user text before routing or storage.
            had_pii = self._scrubber.contains_pii(req.message)
            clean_message = self._scrubber.scrub_text(req.message)

            # 3. Record and compact session history window.
            self._history[req.session_id].append({"role": "user", "content": clean_message})
            compaction_meta = self._compactor.compact(self._history[req.session_id])
            if compaction_meta["compacted"]:
                self._history[req.session_id] = compaction_meta["retained_messages"]

            # 4. Strategic model routing (Flash vs. Pro).
            model_id, model_tier, routing_rationale = self._router.route_prompt(clean_message)

            # 5. Live ADK Runner mode when explicitly requested and credentials exist.
            if req.mode == "live":
                live_result = await self._run_live_adk(req, clean_message, model_id, model_tier.value, routing_rationale, had_pii)
                return live_result

            # 6. Deterministic local execution mirroring the full ADK pipeline.
            return await self._run_deterministic_pipeline(
                req=req,
                clean_message=clean_message,
                model_id=model_id,
                model_tier=model_tier.value,
                routing_rationale=routing_rationale,
                had_pii=had_pii,
                compaction_meta=compaction_meta,
            )

    async def _run_live_adk(
        self,
        req: ChatRequest,
        clean_message: str,
        model_id: str,
        model_tier: str,
        routing_rationale: str,
        had_pii: bool,
    ) -> dict[str, Any]:
        """Invoke the live Google ADK Runner against Vertex AI / Gemini."""
        user_id = "operator-local"
        content = types.Content(
            role="user",
            parts=[
                types.Part(
                    text=(
                        f"{clean_message}\n\n"
                        f"Context: service_name={req.service_name}, "
                        f"release_version={req.release_version}, "
                        f"change_ticket_id={req.change_ticket_id}, "
                        f"canary_traffic_pct={req.canary_traffic_pct}, "
                        f"has_signed_sbom={req.has_signed_sbom}."
                    )
                )
            ],
        )
        final_chunks: list[str] = []
        with traced_span("adk.runner.run_async", {"adk.model": model_id, "adk.session_id": req.session_id}):
            async for event in self._runner.run_async(
                user_id=user_id,
                session_id=req.session_id,
                new_message=content,
            ):
                if event.content and event.content.parts:
                    for part in event.content.parts:
                        if part.text:
                            final_chunks.append(part.text)
        response_text = self._scrubber.scrub_text("\n\n".join(final_chunks).strip())
        self._history[req.session_id].append({"role": "assistant", "content": response_text})
        return {
            "status": "ok",
            "mode_executed": "live_adk",
            "decision": "SEE_AGENT_BRIEF",
            "model_used": model_id,
            "model_tier": model_tier,
            "routing_rationale": routing_rationale,
            "response_text": response_text or "Live ADK run completed with no text payload.",
            "pii_redacted": had_pii,
            "diagnostics": {},
            "pending_approval": None,
        }

    async def _run_deterministic_pipeline(
        self,
        *,
        req: ChatRequest,
        clean_message: str,
        model_id: str,
        model_tier: str,
        routing_rationale: str,
        had_pii: bool,
        compaction_meta: dict[str, Any],
    ) -> dict[str, Any]:
        """Run the full Parallel -> Self-Eval -> HITL pipeline deterministically."""
        # Stage 1: Parallel read-only diagnostics with Intent-vs-Outcome capture
        def _tracked_call(agent_name: str, tool_fn: Any, **kwargs: Any) -> dict[str, Any]:
            call_id = f"call-{secrets.token_hex(4)}"
            self._tracker.record_intent(
                call_id=call_id,
                agent_name=agent_name,
                tool_name=tool_fn.__name__,
                tool_args=kwargs,
                intent_summary=f"{agent_name} invokes {tool_fn.__name__}",
            )
            res = tool_fn(**kwargs)
            self._tracker.record_outcome(call_id=call_id, result=res)
            return res

        telemetry = _tracked_call(
            "canary_telemetry_analyst",
            inspect_canary_telemetry_metrics,
            service_name=req.service_name,
            release_version=req.release_version,
            environment="canary",
        )
        observed_err = (
            float(telemetry.get("canary_error_rate_pct", 0.0))
            if telemetry.get("status") == "ok"
            else 0.0
        )
        burn = _tracked_call(
            "canary_telemetry_analyst",
            calculate_error_budget_burn,
            service_name=req.service_name,
            observed_error_rate_pct=observed_err,
            slo_target_pct=99.9,
        )
        compliance = _tracked_call(
            "compliance_policy_auditor",
            validate_release_manifest_compliance,
            service_name=req.service_name,
            release_version=req.release_version,
            change_ticket_id=req.change_ticket_id,
            has_signed_sbom=req.has_signed_sbom,
            canary_traffic_pct=req.canary_traffic_pct,
        )
        runbooks = _tracked_call(
            "runbook_research_specialist",
            search_incident_runbooks,
            query=f"{req.service_name} {clean_message}",
            service_name=req.service_name,
            top_k=2,
        )
        past_lessons = await self._memory_store.search_lessons(
            query=f"{req.service_name} {clean_message}",
            service_name=req.service_name,
            limit=3,
        )

        # Stage 2: Decision synthesis + deterministic self-eval critic check
        compliance_blocked = compliance.get("gate_decision") == "BLOCK"
        burn_mult = float(burn.get("burn_rate_multiplier", 0.0)) if burn.get("status") == "ok" else 0.0
        telemetry_critical = telemetry.get("health_verdict") == "critical"

        if telemetry.get("status") == "error":
            decision = "HOLD"
        elif telemetry_critical or burn_mult >= 14.4:
            decision = "ROLLBACK_PENDING_APPROVAL"
        elif compliance_blocked or burn_mult >= 6.0 or telemetry.get("health_verdict") == "degraded":
            decision = "HOLD"
        else:
            decision = "PROMOTE"

        top_rb = runbooks.get("matches", [{}])[0] if runbooks.get("matches") else {}
        rb_ref = top_rb.get("runbook_id", "RB-GEN-900")
        steps = top_rb.get("mitigation_steps", ["Monitor canary soak metrics for 15 minutes."])

        draft = (
            f"Release Decision: {decision}\n"
            f"Service: {req.service_name} @ {req.release_version} ({req.change_ticket_id})\n"
            f"Telemetry: {telemetry.get('anomaly_summary') or telemetry.get('message')}\n"
            f"Error Budget Burn: {burn_mult}x monthly budget rate "
            f"(freeze_recommended={burn.get('freeze_recommended', False)}).\n"
            f"Compliance Gate: {compliance.get('gate_decision', 'UNKNOWN')}.\n"
            f"Runbook Reference: {rb_ref} — Next steps: {' '.join(steps[:2])}"
        )
        critic_verdict = self._self_eval.evaluate_draft(
            draft,
            burn_rate_multiplier=burn_mult,
            compliance_blocked=compliance_blocked,
        )

        # Stage 3: High-stakes HITL hook when rollback or advisory is requested/required
        pending_approval: dict[str, Any] | None = None
        lower_msg = clean_message.lower()
        wants_rollback = "rollback" in lower_msg or decision == "ROLLBACK_PENDING_APPROVAL"
        wants_advisory = "advisory" in lower_msg or "status update" in lower_msg

        if wants_rollback and telemetry.get("status") == "ok":
            stable_target = next(
                (
                    ver
                    for (svc, ver), snap in SYNTHETIC_TELEMETRY_DB.items()
                    if svc == req.service_name and snap["health_verdict"] == "healthy"
                ),
                "v1.0.0",
            )
            pending_approval = _tracked_call(
                "governed_action_executor",
                execute_production_canary_rollback,
                service_name=req.service_name,
                from_version=req.release_version,
                target_stable_version=stable_target,
                reason=f"Canary burn rate {burn_mult}x exceeded SRE freeze threshold ({rb_ref}).",
                change_ticket_id=req.change_ticket_id,
            )
        elif wants_advisory:
            pending_approval = _tracked_call(
                "governed_action_executor",
                publish_stakeholder_status_update,
                incident_id="INC-5012",
                channel="status-page",
                headline=f"{req.service_name} {req.release_version} release governance update",
                body=draft,
            )

        # Stage 4: Non-blocking async memory consolidation
        self._memory_store.schedule_background_consolidation(
            session_id=req.session_id,
            service_name=req.service_name,
            category=f"decision_{decision.lower()}",
            summary=draft,
        )
        self._history[req.session_id].append({"role": "assistant", "content": draft})

        return {
            "status": "ok",
            "mode_executed": "deterministic_pipeline",
            "decision": decision,
            "model_used": model_id,
            "model_tier": model_tier,
            "routing_rationale": routing_rationale,
            "response_text": draft,
            "pii_redacted": had_pii,
            "self_eval": critic_verdict.model_dump(mode="json"),
            "compaction": {
                "compacted": compaction_meta["compacted"],
                "original_tokens": compaction_meta["original_tokens"],
                "compacted_tokens": compaction_meta["compacted_tokens"],
            },
            "past_lessons_count": len(past_lessons),
            "diagnostics": {
                "telemetry": telemetry,
                "error_budget": burn,
                "compliance": compliance,
                "runbooks": runbooks,
            },
            "pending_approval": pending_approval,
        }

    def decide_approval(self, approval_id: str, req: ApprovalDecisionRequest) -> dict[str, Any]:
        """Apply human operator approval or rejection and execute if approved."""
        with traced_span(
            "api.hitl_decision",
            {"approval.id": approval_id, "decision": req.decision},
        ):
            if req.decision == "reject":
                return self._hitl_gate.reject(approval_id, req.operator_id, req.reason)

            approved = self._hitl_gate.approve(approval_id, req.operator_id)
            if approved.get("status") != "approved":
                return approved

            token = approved["human_approval_token"]
            tool_name = approved["tool_name"]
            record = next(
                (r for r in self._hitl_gate.list_requests() if r["approval_id"] == approval_id),
                None,
            )
            args = dict(record["sanitized_args"]) if record else {}
            if tool_name == "execute_production_canary_rollback":
                exec_res = execute_production_canary_rollback(
                    service_name=args["service_name"],
                    from_version=args["from_version"],
                    target_stable_version=args["target_stable_version"],
                    reason=args["reason"],
                    change_ticket_id=args["change_ticket_id"],
                    human_approval_token=token,
                )
            elif tool_name == "publish_stakeholder_status_update":
                exec_res = publish_stakeholder_status_update(
                    incident_id=args["incident_id"],
                    channel=args["channel"],
                    headline=args["headline"],
                    body=args["body"],
                    human_approval_token=token,
                )
            else:
                exec_res = {"status": "error", "message": f"Unsupported HITL tool '{tool_name}'."}

            return {
                "status": "executed" if exec_res.get("status") == "executed" else "error",
                "approval_id": approval_id,
                "approved_by": approved["approved_by"],
                "execution_receipt": exec_res,
            }


service = ReleaseGuardService()
web_app = FastAPI(
    title="Meridian Release Guard",
    version="1.0.0",
    docs_url="/docs",
    redoc_url=None,
)


@web_app.middleware("http")
async def security_headers_and_rate_limit(request: Request, call_next: Any) -> Response:
    """Enforce strict HTTP security headers and basic per-IP rate limiting."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.monotonic()
    bucket = _RATE_BUCKETS[client_ip]
    while bucket and now - bucket[0] > 60.0:
        bucket.popleft()
    if len(bucket) >= _RATE_LIMIT_MAX_PER_MIN:
        raise HTTPException(status_code=429, detail="Rate limit exceeded; retry in 60 seconds.")
    bucket.append(now)

    response: Response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    return response


if FRONTEND_DIR.exists():
    web_app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@web_app.get("/")
async def index() -> FileResponse:
    """Serve the interactive Meridian Release Guard console."""
    return FileResponse(FRONTEND_DIR / "index.html")


@web_app.get("/api/health")
@web_app.get("/healthz")
async def healthz() -> dict[str, Any]:
    """Health check endpoint for Cloud Run & local probes."""
    return {
        "status": "healthy",
        "service": settings.app_name,
        "storage_backend": settings.storage_backend,
        "supported_services": SUPPORTED_SERVICES,
    }


@web_app.get("/.well-known/agent.json")
async def agent_card(request: Request) -> dict[str, Any]:
    """Publish A2A Agent Card discovery document."""
    base_url = str(request.base_url).rstrip("/")
    return build_agent_card(base_url=base_url)


@web_app.post("/api/chat")
async def api_chat(req: ChatRequest) -> dict[str, Any]:
    """Run a release governance assessment turn."""
    # TODO(security): Enforce Cloud Run IAM / OIDC bearer token verification in production.
    return await service.handle_chat(req)


@web_app.post("/api/approvals/{approval_id}/decide")
async def api_decide_approval(approval_id: str, req: ApprovalDecisionRequest) -> dict[str, Any]:
    """Approve or reject a paused Human-in-the-Loop high-stakes action."""
    # TODO(security): Bind operator_id to verified OIDC JWT identity in production.
    result = service.decide_approval(approval_id, req)
    if result.get("status") == "error":
        raise HTTPException(status_code=400, detail=result.get("message", "Approval failed."))
    return result


@web_app.get("/api/observability")
async def api_observability() -> dict[str, Any]:
    """Expose recent traces, intent-vs-outcome audit trails, and HITL queue."""
    lessons = await get_memory_store().search_lessons(query="", limit=5)
    return {
        "status": "ok",
        "spans": get_span_collector().recent_spans(limit=25),
        "intent_outcomes": get_intent_tracker().recent_records(limit=25),
        "hitl_requests": get_hitl_gate().list_requests(),
        "recent_memories": [
            {
                "memory_id": m.memory_id,
                "service_name": m.service_name,
                "category": m.category,
                "summary": m.summary,
                "created_at_utc": m.created_at_utc,
            }
            for m in lessons
        ],
    }


def main() -> None:
    """CLI entrypoint supporting ``serve`` and ``demo`` subcommands."""
    parser = argparse.ArgumentParser(description="Meridian Release Guard CLI & Web Server")
    parser.add_argument(
        "command",
        nargs="?",
        default="serve",
        choices=["serve", "demo"],
        help="Start FastAPI server ('serve') or run one-shot release assessment ('demo').",
    )
    parser.add_argument("--host", default=settings.app_host)
    parser.add_argument("--port", type=int, default=settings.app_port)
    parser.add_argument("--service", default="checkout-api")
    parser.add_argument("--version", default="v4.12.0")
    parser.add_argument("--mode", default="deterministic", choices=["deterministic", "live"])
    args = parser.parse_args()

    if args.command == "demo":
        res = asyncio.run(
            service.handle_chat(
                ChatRequest(
                    message=f"Evaluate canary release readiness for {args.service} {args.version} and prepare rollback if critical.",
                    service_name=args.service,
                    release_version=args.version,
                    mode=args.mode,
                )
            )
        )
        logger.info("Demo assessment completed", extra={"event_type": "cli_demo", "result": res})
        return

    uvicorn.run(web_app, host=args.host, port=args.port, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
