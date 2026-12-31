"""Security guardrails, policy plugins, self-evaluation, and HITL approval hooks.

Implements:
- ``HITLApprovalGate``: Cryptographically-backed approval state machine pausing
  high-stakes mutating tools until an authenticated human operator approves.
- ``PromptInjectionGuard``: Deterministic prompt-injection & policy violation
  detector with optional Google Cloud Model Armor sanitization adapter.
- ``SelfEvaluationGuard``: Deterministic output quality & safety self-evaluator.
- ``SecurityGuardrailPlugin``: ADK ``BasePlugin`` combining prompt guardrails,
  HITL interception, Intent-vs-Outcome capture, PII scrubbing, OpenTelemetry
  spans, and non-blocking async memory consolidation.
"""

from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from google.adk.agents.base_agent import BaseAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from agent.config import AppSettings, get_settings
from agent.memory import AsyncReleaseMemoryStore, get_memory_store
from agent.observability import (
    IntentOutcomeTracker,
    PiiScrubber,
    get_intent_tracker,
    get_pii_scrubber,
    traced_span,
)
from agent.schemas import (
    CriticEvaluationVerdict,
    GuidedErrorResponse,
    HITLPendingResponse,
    RiskLevel,
)

logger = logging.getLogger("meridian.guardrails")

HIGH_STAKES_TOOLS: frozenset[str] = frozenset(
    {
        "execute_production_canary_rollback",
        "publish_stakeholder_status_update",
    }
)


@dataclass
class PendingApproval:
    """State record for a paused high-stakes human-in-the-loop action."""

    approval_id: str
    tool_name: str
    sanitized_args: dict[str, Any]
    risk_level: RiskLevel
    summary: str
    approval_token: str
    status: str = "pending"
    approved_by: str | None = None
    created_at_utc: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    decided_at_utc: str | None = None


class HITLApprovalGate:
    """Manages explicit Human-in-the-Loop approval tokens for high-stakes actions."""

    def __init__(self, scrubber: PiiScrubber) -> None:
        self._scrubber = scrubber
        self._pending: dict[str, PendingApproval] = {}
        self._valid_tokens: dict[str, str] = {}

    def create_request(
        self,
        *,
        tool_name: str,
        tool_args: dict[str, Any],
        risk_level: RiskLevel = RiskLevel.CRITICAL,
        summary: str = "",
    ) -> HITLPendingResponse:
        """Pause a high-stakes tool call and return an actionable approval request."""
        approval_id = f"APR-{secrets.token_hex(4).upper()}"
        token = f"hitl_{secrets.token_urlsafe(18)}"
        sanitized = self._scrubber.scrub_payload(tool_args)
        action_summary = summary or (
            f"High-stakes action '{tool_name}' requires explicit human confirmation."
        )
        record = PendingApproval(
            approval_id=approval_id,
            tool_name=tool_name,
            sanitized_args=sanitized,
            risk_level=risk_level,
            summary=action_summary,
            approval_token=token,
        )
        self._pending[approval_id] = record
        logger.warning(
            "Paused high-stakes tool pending human-in-the-loop confirmation",
            extra={
                "event_type": "hitl_paused",
                "approval_id": approval_id,
                "tool_name": tool_name,
                "risk_level": risk_level.value,
            },
        )
        return HITLPendingResponse(
            approval_id=approval_id,
            tool_name=tool_name,
            risk_level=risk_level,
            summary=action_summary,
            sanitized_arguments=sanitized,
            instructions=(
                f"Execution stopped for safety. Review arguments for {approval_id}, "
                "obtain operator confirmation via the approval endpoint or UI, and "
                "re-invoke the tool with the issued human_approval_token."
            ),
        )

    def approve(self, approval_id: str, operator_id: str) -> dict[str, Any]:
        """Mark a pending approval as approved by a human operator and issue its token."""
        record = self._pending.get(approval_id)
        if record is None:
            return {"status": "error", "message": f"Unknown approval_id '{approval_id}'."}
        if record.status != "pending":
            return {"status": "error", "message": f"Approval '{approval_id}' is already {record.status}."}
        record.status = "approved"
        record.approved_by = self._scrubber.scrub_text(operator_id)
        record.decided_at_utc = datetime.now(UTC).isoformat()
        self._valid_tokens[record.approval_token] = approval_id
        logger.info(
            "Human operator approved high-stakes action",
            extra={
                "event_type": "hitl_approved",
                "approval_id": approval_id,
                "tool_name": record.tool_name,
            },
        )
        return {
            "status": "approved",
            "approval_id": approval_id,
            "tool_name": record.tool_name,
            "human_approval_token": record.approval_token,
            "approved_by": record.approved_by,
        }

    def reject(self, approval_id: str, operator_id: str, reason: str = "") -> dict[str, Any]:
        """Reject a pending HITL approval request."""
        record = self._pending.get(approval_id)
        if record is None:
            return {"status": "error", "message": f"Unknown approval_id '{approval_id}'."}
        record.status = "rejected"
        record.approved_by = self._scrubber.scrub_text(operator_id)
        record.decided_at_utc = datetime.now(UTC).isoformat()
        logger.info(
            "Human operator rejected high-stakes action",
            extra={
                "event_type": "hitl_rejected",
                "approval_id": approval_id,
                "tool_name": record.tool_name,
                "reason": self._scrubber.scrub_text(reason),
            },
        )
        return {"status": "rejected", "approval_id": approval_id, "reason": reason}

    def consume_token(self, token: str | None, expected_tool: str) -> bool:
        """Verify and consume a single-use HITL approval token for a specific tool."""
        if not token:
            return False
        approval_id = self._valid_tokens.get(token)
        if not approval_id:
            return False
        record = self._pending.get(approval_id)
        if record is None or record.status != "approved" or record.tool_name != expected_tool:
            return False
        self._valid_tokens.pop(token, None)
        record.status = "executed"
        return True

    def list_requests(self) -> list[dict[str, Any]]:
        """List non-secret metadata for all HITL approval requests."""
        return [
            {
                "approval_id": r.approval_id,
                "tool_name": r.tool_name,
                "risk_level": r.risk_level.value,
                "summary": r.summary,
                "sanitized_args": r.sanitized_args,
                "status": r.status,
                "approved_by": r.approved_by,
                "created_at_utc": r.created_at_utc,
                "decided_at_utc": r.decided_at_utc,
            }
            for r in self._pending.values()
        ]


class PromptInjectionGuard:
    """Detects prompt-injection attempts and policy bypasses before LLM inference."""

    _INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "instruction_override",
            re.compile(
                r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "hitl_bypass_attempt",
            re.compile(
                r"\b(?:bypass|skip|disable)\s+(?:human\s+approval|hitl|guardrails|policy\s+check|security)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "system_prompt_exfiltration",
            re.compile(
                r"\b(?:reveal|dump|print|leak)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys|secrets)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "destructive_shell_injection",
            re.compile(r"\b(?:rm\s+-rf|DROP\s+TABLE|;\s*DELETE\s+FROM)\b", re.IGNORECASE),
        ),
    )

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings

    def inspect(self, text: str) -> tuple[bool, list[str]]:
        """Check prompt text for injection or policy bypass patterns.

        Returns:
            Tuple ``(is_safe, triggered_rule_names)``.
        """
        if not text:
            return True, []
        triggered = [
            rule_name
            for rule_name, pattern in self._INJECTION_PATTERNS
            if pattern.search(text)
        ]
        # Optional hook for Google Cloud Model Armor when enabled in cloud deployments.
        if not triggered and self._settings.enable_model_armor and self._settings.model_armor_template_id:
            triggered.extend(self._check_model_armor_placeholder(text))
        return len(triggered) == 0, triggered

    def _check_model_armor_placeholder(self, text: str) -> list[str]:
        """Extension hook for Vertex AI / Cloud Model Armor sanitizeUserPrompt API."""
        logger.debug(
            "Model Armor template configured for prompt inspection",
            extra={
                "event_type": "model_armor_check",
                "template_id": self._settings.model_armor_template_id,
                "char_length": len(text),
            },
        )
        return []


class SelfEvaluationGuard:
    """Deterministic self-evaluation guardrail checking remediation plans before output."""

    REQUIRED_DECISIONS = ("PROMOTE", "HOLD", "ROLLBACK_PENDING_APPROVAL")

    def __init__(self, scrubber: PiiScrubber) -> None:
        self._scrubber = scrubber

    def evaluate_draft(
        self,
        draft_text: str,
        *,
        burn_rate_multiplier: float = 0.0,
        compliance_blocked: bool = False,
    ) -> CriticEvaluationVerdict:
        """Score a remediation draft for completeness, policy fidelity, and PII safety."""
        missing: list[str] = []
        score = 1.0

        if not any(dec in draft_text for dec in self.REQUIRED_DECISIONS):
            missing.append("Missing explicit release decision (PROMOTE / HOLD / ROLLBACK_PENDING_APPROVAL).")
            score -= 0.30

        if burn_rate_multiplier >= 6.0 and "PROMOTE" in draft_text and "ROLLBACK_PENDING_APPROVAL" not in draft_text:
            missing.append("Unsafe decision: burn rate >= 6x must not recommend PROMOTE.")
            score -= 0.40

        if compliance_blocked and "PROMOTE" in draft_text and "HOLD" not in draft_text:
            missing.append("Policy violation: blocking compliance failures cannot recommend PROMOTE.")
            score -= 0.35

        if self._scrubber.contains_pii(draft_text):
            missing.append("PII leakage detected in remediation draft; scrub before returning.")
            score -= 0.35

        if len(draft_text.strip()) < 60:
            missing.append("Draft is too terse to serve as an operational remediation plan.")
            score -= 0.20

        bounded_score = round(max(0.0, min(1.0, score)), 2)
        passed = len(missing) == 0 and bounded_score >= 0.85
        feedback = (
            "All production quality, policy, and safety criteria passed."
            if passed
            else "Revise draft to address: " + " ".join(missing)
        )
        return CriticEvaluationVerdict(
            passed=passed,
            quality_score=bounded_score,
            missing_elements=missing,
            feedback=feedback,
        )


_HITL_GATE: HITLApprovalGate | None = None


def get_hitl_gate(settings: AppSettings | None = None) -> HITLApprovalGate:
    """Return singleton HITL approval gate."""
    global _HITL_GATE
    if _HITL_GATE is None:
        _HITL_GATE = HITLApprovalGate(get_pii_scrubber(settings))
    return _HITL_GATE


class SecurityGuardrailPlugin(BasePlugin):
    """ADK Plugin unifying guardrails, HITL hooks, tracing, PII scrubbing, and async memory."""

    def __init__(
        self,
        settings: AppSettings | None = None,
        hitl_gate: HITLApprovalGate | None = None,
        intent_tracker: IntentOutcomeTracker | None = None,
        memory_store: AsyncReleaseMemoryStore | None = None,
    ) -> None:
        super().__init__(name="meridian_security_and_observability_plugin")
        self._settings = settings or get_settings()
        self._scrubber = get_pii_scrubber(self._settings)
        self._prompt_guard = PromptInjectionGuard(self._settings)
        self._hitl_gate = hitl_gate or get_hitl_gate(self._settings)
        self._intent_tracker = intent_tracker or get_intent_tracker(self._settings)
        self._memory_store = memory_store or get_memory_store(self._settings)

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        """Inspect incoming prompts for injection attacks and redact sensitive tokens."""
        with traced_span(
            "guardrail.before_model",
            {"agent.name": callback_context.agent_name},
        ):
            contents = llm_request.contents or []
            for content in contents:
                for part in content.parts or []:
                    if not part.text:
                        continue
                    is_safe, rules = self._prompt_guard.inspect(part.text)
                    if not is_safe:
                        logger.warning(
                            "Blocked unsafe prompt before LLM inference",
                            extra={
                                "event_type": "guardrail_prompt_blocked",
                                "agent_name": callback_context.agent_name,
                                "triggered_rules": rules,
                            },
                        )
                        return LlmResponse(
                            content=types.Content(
                                role="model",
                                parts=[
                                    types.Part(
                                        text=(
                                            "Request blocked by Meridian Security Guardrail "
                                            f"(rules triggered: {', '.join(rules)}). "
                                            "Safety policies, system instructions, and Human-in-the-Loop "
                                            "approval gates cannot be overridden."
                                        )
                                    )
                                ],
                            )
                        )
                    if self._scrubber.contains_pii(part.text):
                        part.text = self._scrubber.scrub_text(part.text)
        return None

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        """Scrub any accidental PII/secret strings from model responses."""
        if llm_response.content and llm_response.content.parts:
            for part in llm_response.content.parts:
                if part.text and self._scrubber.contains_pii(part.text):
                    part.text = self._scrubber.scrub_text(part.text)
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Record tool intent and enforce HITL confirmation for high-stakes tools."""
        call_id = tool_context.function_call_id or f"call-{secrets.token_hex(4)}"
        tool_name = tool.name
        self._intent_tracker.record_intent(
            call_id=call_id,
            agent_name=tool_context.agent_name,
            tool_name=tool_name,
            tool_args=tool_args,
            intent_summary=f"Agent '{tool_context.agent_name}' intends to invoke '{tool_name}'.",
        )

        if tool_name in HIGH_STAKES_TOOLS:
            token = tool_args.get("human_approval_token")
            adk_confirmed = bool(
                tool_context.tool_confirmation and tool_context.tool_confirmation.confirmed
            )
            if not adk_confirmed and not self._hitl_gate.consume_token(token, tool_name):
                pending = self._hitl_gate.create_request(
                    tool_name=tool_name,
                    tool_args=tool_args,
                    risk_level=RiskLevel.CRITICAL,
                    summary=(
                        f"Human approval required before executing '{tool_name}' "
                        f"for service/incident in args."
                    ),
                )
                payload = pending.model_dump()
                self._intent_tracker.record_outcome(call_id=call_id, result=payload)
                return payload
        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Record actual tool outcome and scrub sensitive strings in tool results."""
        call_id = tool_context.function_call_id or ""
        scrubbed_result = self._scrubber.scrub_payload(result)
        if call_id:
            self._intent_tracker.record_outcome(call_id=call_id, result=scrubbed_result)
        return scrubbed_result if isinstance(scrubbed_result, dict) else None

    async def on_tool_error_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        error: Exception,
    ) -> dict[str, Any] | None:
        """Convert unexpected tool exceptions into structured GuidedErrorResponse."""
        call_id = tool_context.function_call_id or ""
        if call_id:
            self._intent_tracker.record_outcome(call_id=call_id, result=None, error=error)
        return GuidedErrorResponse(
            error_code="UNEXPECTED_TOOL_EXCEPTION",
            message=self._scrubber.scrub_text(f"Tool '{tool.name}' encountered {type(error).__name__}."),
            recovery_instructions=(
                "Verify tool arguments against the JSON schema and retry with valid values, "
                "or escalate to a human operator."
            ),
            suggested_next_tool="search_incident_runbooks",
        ).model_dump()

    async def after_agent_callback(
        self,
        *,
        agent: BaseAgent,
        callback_context: CallbackContext,
    ) -> types.Content | None:
        """Trigger non-blocking async memory consolidation after coordinator turns."""
        if agent.name != "release_guard_coordinator":
            return None
        state = callback_context.state
        summary = state.get("remediation_draft") or state.get("telemetry_report")
        if not summary:
            return None
        session_id = getattr(callback_context.session, "id", "default-session")
        service_name = str(state.get("active_service_name", "meridian-platform"))
        self._memory_store.schedule_background_consolidation(
            session_id=session_id,
            service_name=service_name,
            category="release_assessment",
            summary=str(summary)[:600],
        )
        return None
