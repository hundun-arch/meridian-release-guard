"""Structured JSON logging, PII redaction, Intent-vs-Outcome tracking, and OpenTelemetry.

Provides:
- ``PiiScrubber``: Scrubs PII and secret tokens via Google Cloud Sensitive Data
  Protection (DLP) when enabled, with deterministic regex fallback everywhere.
- ``JsonLogFormatter``: Cloud Logging-compatible structured JSON log formatter
  with automatic trace/span correlation and PII redaction.
- ``IntentOutcomeTracker``: Records every agent tool call's intended action
  before execution and reconciles it against the actual outcome afterward.
- ``configure_tracing``: Configures OpenTelemetry distributed tracing with
  Google Cloud Trace exporter support and local in-memory span inspection.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)

from agent.config import AppSettings, get_settings


class PiiScrubber:
    """Redacts PII and credential patterns before logging or memory persistence.

    Supports Google Cloud Sensitive Data Protection (Cloud DLP) when
    ``ENABLE_CLOUD_DLP=true`` and a GCP project is configured, and always runs a
    deterministic local regex pass as defense-in-depth / offline fallback.
    """

    _PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "PRIVATE_KEY",
            re.compile(
                r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]+?-----END [A-Z ]+PRIVATE KEY-----"
            ),
        ),
        (
            "API_KEY",
            re.compile(
                r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
            ),
        ),
        (
            "BEARER_TOKEN",
            re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b", re.IGNORECASE),
        ),
        (
            "JWT",
            re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        ),
        (
            "SSN",
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        ),
        (
            "CREDIT_CARD",
            re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        ),
        (
            "EMAIL",
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ),
        (
            "PHONE",
            re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"),
        ),
        (
            "IPV4",
            re.compile(
                r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
            ),
        ),
    )

    _SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
        {
            "api_key",
            "apikey",
            "password",
            "passwd",
            "secret",
            "token",
            "human_approval_token",
            "authorization",
            "credential",
            "ssn",
            "credit_card",
        }
    )

    def __init__(self, enable_cloud_dlp: bool = False, project_id: str = "") -> None:
        self._enable_cloud_dlp = enable_cloud_dlp and bool(project_id)
        self._project_id = project_id
        self._dlp_client: Any = None

    def _scrub_with_cloud_dlp(self, text: str) -> str:
        """Optionally invoke Google Cloud DLP deidentify_content API."""
        if not self._enable_cloud_dlp:
            return text
        try:  # pragma: no cover - requires live GCP DLP API
            from google.cloud import dlp_v2

            if self._dlp_client is None:
                self._dlp_client = dlp_v2.DlpServiceClient()
            parent = f"projects/{self._project_id}/locations/global"
            inspect_config = {
                "info_types": [
                    {"name": "EMAIL_ADDRESS"},
                    {"name": "PHONE_NUMBER"},
                    {"name": "US_SOCIAL_SECURITY_NUMBER"},
                    {"name": "CREDIT_CARD_NUMBER"},
                    {"name": "AUTH_TOKEN"},
                    {"name": "GCP_API_KEY"},
                ]
            }
            deidentify_config = {
                "info_type_transformations": {
                    "transformations": [
                        {
                            "primitive_transformation": {
                                "replace_with_info_type_config": {}
                            }
                        }
                    ]
                }
            }
            response = self._dlp_client.deidentify_content(
                request={
                    "parent": parent,
                    "inspect_config": inspect_config,
                    "deidentify_config": deidentify_config,
                    "item": {"value": text},
                }
            )
            return response.item.value
        except Exception:
            # Fail safely to deterministic regex scrubbing below.
            return text

    def scrub_text(self, text: str) -> str:
        """Redact sensitive entities from free-form text."""
        if not text:
            return text
        redacted = self._scrub_with_cloud_dlp(text)
        for label, pattern in self._PATTERNS:
            redacted = pattern.sub(f"[REDACTED_{label}]", redacted)
        return redacted

    def scrub_payload(self, value: Any) -> Any:
        """Recursively redact sensitive fields and values in JSON-like structures."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for key, item in value.items():
                key_lower = str(key).lower()
                if any(s in key_lower for s in self._SENSITIVE_KEY_NAMES):
                    cleaned[key] = "[REDACTED_SECRET]"
                else:
                    cleaned[key] = self.scrub_payload(item)
            return cleaned
        if isinstance(value, list):
            return [self.scrub_payload(elem) for elem in value]
        if isinstance(value, tuple):
            return [self.scrub_payload(elem) for elem in value]
        return value

    def contains_pii(self, text: str) -> bool:
        """Return True if any PII or secret pattern is detected in text."""
        return any(pattern.search(text) for _, pattern in self._PATTERNS)


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON with PII redaction."""

    _RESERVED_FIELDS: frozenset[str] = frozenset(
        {
            "name",
            "msg",
            "args",
            "levelname",
            "levelno",
            "pathname",
            "filename",
            "module",
            "exc_info",
            "exc_text",
            "stack_info",
            "lineno",
            "funcName",
            "created",
            "msecs",
            "relativeCreated",
            "thread",
            "threadName",
            "processName",
            "process",
            "taskName",
            "message",
        }
    )

    def __init__(self, scrubber: PiiScrubber) -> None:
        super().__init__()
        self._scrubber = scrubber

    def format(self, record: logging.LogRecord) -> str:
        span = trace.get_current_span()
        span_ctx = span.get_span_context() if span else None
        trace_id = f"{span_ctx.trace_id:032x}" if span_ctx and span_ctx.is_valid else None
        span_id = f"{span_ctx.span_id:016x}" if span_ctx and span_ctx.is_valid else None

        raw_extra: dict[str, Any] = {
            key: value
            for key, value in record.__dict__.items()
            if key not in self._RESERVED_FIELDS and not key.startswith("_")
        }
        extra_metadata = self._scrubber.scrub_payload(raw_extra)

        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": self._scrubber.scrub_text(record.getMessage()),
            "trace_id": trace_id,
            "span_id": span_id,
            "metadata": extra_metadata,
        }
        if record.exc_info:
            payload["exception"] = self._scrubber.scrub_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


class InMemorySpanCollector(SpanExporter):
    """Lightweight OpenTelemetry exporter retaining recent spans for tests & UI."""

    def __init__(self, max_spans: int = 200) -> None:
        self._spans: deque[dict[str, Any]] = deque(maxlen=max_spans)

    def export(self, spans: Any) -> SpanExportResult:
        for span in spans:
            ctx = span.get_span_context()
            self._spans.append(
                {
                    "name": span.name,
                    "trace_id": f"{ctx.trace_id:032x}" if ctx else "",
                    "span_id": f"{ctx.span_id:016x}" if ctx else "",
                    "status": span.status.status_code.name,
                    "duration_ms": round((span.end_time - span.start_time) / 1_000_000, 2)
                    if span.end_time and span.start_time
                    else 0.0,
                    "attributes": dict(span.attributes or {}),
                }
            )
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None

    def recent_spans(self, limit: int = 30) -> list[dict[str, Any]]:
        return list(self._spans)[-limit:]

    def clear(self) -> None:
        self._spans.clear()


@dataclass
class IntentOutcomeRecord:
    """Audit record pairing an agent's pre-execution intent with actual outcome."""

    record_id: str
    agent_name: str
    tool_name: str
    intended_args: dict[str, Any]
    intent_summary: str
    started_at_utc: str
    trace_id: str | None = None
    completed_at_utc: str | None = None
    latency_ms: float | None = None
    actual_status: str = "pending"
    outcome_summary: str = ""
    outcome_matches_intent: bool | None = None
    error_code: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class IntentOutcomeTracker:
    """Captures pre-execution intent and post-execution outcome for every tool call."""

    def __init__(self, scrubber: PiiScrubber, max_records: int = 200) -> None:
        self._scrubber = scrubber
        self._logger = logging.getLogger("meridian.intent_outcome")
        self._inflight: dict[str, tuple[IntentOutcomeRecord, float]] = {}
        self._completed: deque[IntentOutcomeRecord] = deque(maxlen=max_records)

    def record_intent(
        self,
        *,
        call_id: str,
        agent_name: str,
        tool_name: str,
        tool_args: dict[str, Any],
        intent_summary: str,
    ) -> IntentOutcomeRecord:
        """Log and persist intended tool execution before invoking the tool."""
        span = trace.get_current_span()
        span_ctx = span.get_span_context() if span else None
        trace_id = f"{span_ctx.trace_id:032x}" if span_ctx and span_ctx.is_valid else None
        scrubbed_args = self._scrubber.scrub_payload(tool_args)
        record = IntentOutcomeRecord(
            record_id=call_id,
            agent_name=agent_name,
            tool_name=tool_name,
            intended_args=scrubbed_args,
            intent_summary=self._scrubber.scrub_text(intent_summary),
            started_at_utc=datetime.now(UTC).isoformat(),
            trace_id=trace_id,
        )
        self._inflight[call_id] = (record, time.perf_counter())
        self._logger.info(
            "Agent tool intent captured",
            extra={
                "event_type": "tool_intent",
                "call_id": call_id,
                "agent_name": agent_name,
                "tool_name": tool_name,
                "intended_args": scrubbed_args,
                "intent_summary": record.intent_summary,
            },
        )
        return record

    def record_outcome(
        self,
        *,
        call_id: str,
        result: dict[str, Any] | Any,
        error: Exception | None = None,
    ) -> IntentOutcomeRecord | None:
        """Reconcile post-execution tool outcome against recorded intent."""
        inflight = self._inflight.pop(call_id, None)
        if inflight is None:
            return None
        record, start_perf = inflight
        elapsed_ms = round((time.perf_counter() - start_perf) * 1000, 2)
        record.completed_at_utc = datetime.now(UTC).isoformat()
        record.latency_ms = elapsed_ms

        if error is not None:
            record.actual_status = "exception"
            record.error_code = type(error).__name__
            record.outcome_summary = self._scrubber.scrub_text(str(error))
            record.outcome_matches_intent = False
        elif isinstance(result, dict):
            status = str(result.get("status", "ok"))
            record.actual_status = status
            record.error_code = result.get("error_code")
            summary_source = (
                result.get("message")
                or result.get("summary")
                or result.get("anomaly_summary")
                or result.get("recommendation")
                or result.get("gate_decision")
                or f"status={status}"
            )
            record.outcome_summary = self._scrubber.scrub_text(str(summary_source))
            record.outcome_matches_intent = status in {"ok", "executed", "awaiting_human_approval"}
        else:
            record.actual_status = "ok"
            record.outcome_summary = self._scrubber.scrub_text(str(result)[:240])
            record.outcome_matches_intent = True

        self._completed.append(record)
        self._logger.info(
            "Agent tool outcome captured",
            extra={
                "event_type": "tool_outcome",
                "call_id": call_id,
                "agent_name": record.agent_name,
                "tool_name": record.tool_name,
                "actual_status": record.actual_status,
                "latency_ms": record.latency_ms,
                "outcome_matches_intent": record.outcome_matches_intent,
                "error_code": record.error_code,
                "outcome_summary": record.outcome_summary,
            },
        )
        return record

    def recent_records(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return recent intent-vs-outcome audit trails as serializable dicts."""
        return [asdict(r) for r in list(self._completed)[-limit:]]

    def clear(self) -> None:
        self._inflight.clear()
        self._completed.clear()


_SPAN_COLLECTOR = InMemorySpanCollector()
_TRACING_CONFIGURED = False
_LOGGING_CONFIGURED = False
_SCRUBBER: PiiScrubber | None = None
_INTENT_TRACKER: IntentOutcomeTracker | None = None


def get_pii_scrubber(settings: AppSettings | None = None) -> PiiScrubber:
    """Return singleton PII scrubber configured from runtime settings."""
    global _SCRUBBER
    if _SCRUBBER is None:
        cfg = settings or get_settings()
        _SCRUBBER = PiiScrubber(
            enable_cloud_dlp=cfg.enable_cloud_dlp,
            project_id=cfg.google_cloud_project,
        )
    return _SCRUBBER


def get_intent_tracker(settings: AppSettings | None = None) -> IntentOutcomeTracker:
    """Return singleton IntentOutcomeTracker."""
    global _INTENT_TRACKER
    if _INTENT_TRACKER is None:
        _INTENT_TRACKER = IntentOutcomeTracker(get_pii_scrubber(settings))
    return _INTENT_TRACKER


def get_span_collector() -> InMemorySpanCollector:
    """Return the in-memory OpenTelemetry span collector."""
    return _SPAN_COLLECTOR


def configure_logging(settings: AppSettings | None = None) -> logging.Logger:
    """Configure structured JSON logging across the ``meridian`` logger hierarchy."""
    global _LOGGING_CONFIGURED
    cfg = settings or get_settings()
    root_logger = logging.getLogger("meridian")
    if not _LOGGING_CONFIGURED:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter(get_pii_scrubber(cfg)))
        root_logger.handlers.clear()
        root_logger.addHandler(handler)
        root_logger.propagate = False
        _LOGGING_CONFIGURED = True
    root_logger.setLevel(getattr(logging, cfg.log_level.upper(), logging.INFO))
    return root_logger


def configure_tracing(settings: AppSettings | None = None) -> trace.Tracer:
    """Configure OpenTelemetry TracerProvider with optional Google Cloud Trace export."""
    global _TRACING_CONFIGURED
    cfg = settings or get_settings()
    if not _TRACING_CONFIGURED:
        resource = Resource.create(
            {
                "service.name": cfg.app_name,
                "service.version": "1.0.0",
                "deployment.environment": cfg.environment,
            }
        )
        provider = TracerProvider(resource=resource)
        provider.add_span_processor(SimpleSpanProcessor(_SPAN_COLLECTOR))

        if cfg.enable_cloud_trace and cfg.google_cloud_project:
            try:  # pragma: no cover - requires live GCP Cloud Trace
                from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

                gcp_exporter = CloudTraceSpanExporter(project_id=cfg.google_cloud_project)
                provider.add_span_processor(BatchSpanProcessor(gcp_exporter))
            except Exception as exc:
                logging.getLogger("meridian.tracing").warning(
                    "Cloud Trace exporter unavailable; continuing with local span processor",
                    extra={"event_type": "tracing_fallback", "error_type": type(exc).__name__},
                )

        trace.set_tracer_provider(provider)
        _TRACING_CONFIGURED = True
    return trace.get_tracer("meridian-release-guard")


@contextmanager
def traced_span(name: str, attributes: dict[str, Any] | None = None) -> Iterator[trace.Span]:
    """Context manager wrapping an operation in an OpenTelemetry span."""
    tracer = configure_tracing()
    with tracer.start_as_current_span(name) as span:
        if attributes:
            scrubber = get_pii_scrubber()
            for key, value in attributes.items():
                if isinstance(value, (bool, int, float)):
                    span.set_attribute(key, value)
                else:
                    span.set_attribute(key, scrubber.scrub_text(str(value)))
        yield span
