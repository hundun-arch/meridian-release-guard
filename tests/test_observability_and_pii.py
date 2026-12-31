"""Tests for Observability & Tracing (JSON logs, Intent vs Outcome, OpenTelemetry, PII)."""

from __future__ import annotations

import json
import logging

from agent.observability import (
    IntentOutcomeTracker,
    JsonLogFormatter,
    PiiScrubber,
    configure_tracing,
    get_span_collector,
    traced_span,
)


def test_pii_scrubber_redacts_all_sensitive_entities() -> None:
    scrubber = PiiScrubber()
    sample = (
        "Email alice@example.com phone 415-555-0199 SSN 123-45-6789 "
        "card 4111-2222-3333-4444 ip 192.168.10.24 "
        "bearer Bearer abcdef1234567890"
    )
    cleaned = scrubber.scrub_text(sample)
    assert "alice@example.com" not in cleaned
    assert "415-555-0199" not in cleaned
    assert "123-45-6789" not in cleaned
    assert "4111-2222-3333-4444" not in cleaned
    assert "192.168.10.24" not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_SSN]" in cleaned
    assert "[REDACTED_BEARER_TOKEN]" in cleaned

    nested = scrubber.scrub_payload(
        {"api_key": "fake-secret", "human_approval_token": "tok-123", "note": "email bob@example.com"}
    )
    assert nested["api_key"] == "[REDACTED_SECRET]"
    assert nested["human_approval_token"] == "[REDACTED_SECRET]"
    assert nested["note"] == "email [REDACTED_EMAIL]"


def test_structured_json_log_formatter_scrubs_and_attaches_trace_ids() -> None:
    configure_tracing()
    formatter = JsonLogFormatter(PiiScrubber())
    with traced_span("test.logging.span", {"component": "unit-test"}):
        record = logging.LogRecord(
            name="meridian.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=10,
            msg="Operator email alice@example.com triggered check",
            args=(),
            exc_info=None,
        )
        record.event_type = "unit_test_event"
        record.api_key = "should-not-leak"
        rendered = formatter.format(record)

    parsed = json.loads(rendered)
    assert parsed["severity"] == "INFO"
    assert parsed["trace_id"] is not None and len(parsed["trace_id"]) == 32
    assert "[REDACTED_EMAIL]" in parsed["message"]
    assert parsed["metadata"]["api_key"] == "[REDACTED_SECRET]"


def test_intent_outcome_tracker_and_otel_span_collection() -> None:
    collector = get_span_collector()
    collector.clear()
    tracker = IntentOutcomeTracker(PiiScrubber())

    with traced_span("test.tool.execution", {"tool.name": "inspect_canary_telemetry_metrics"}):
        tracker.record_intent(
            call_id="c-100",
            agent_name="canary_telemetry_analyst",
            tool_name="inspect_canary_telemetry_metrics",
            tool_args={"service_name": "checkout-api", "contact": "sre@example.com"},
            intent_summary="Inspect canary health for checkout-api",
        )
        outcome = tracker.record_outcome(
            call_id="c-100",
            result={"status": "ok", "anomaly_summary": "Canary critical"},
        )

    assert outcome is not None
    assert outcome.outcome_matches_intent is True
    assert outcome.latency_ms is not None and outcome.latency_ms >= 0
    assert outcome.intended_args["contact"] == "[REDACTED_EMAIL]"

    spans = collector.recent_spans(limit=10)
    assert any(s["name"] == "test.tool.execution" for s in spans)
