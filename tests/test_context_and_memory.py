"""Tests for Context & Memory (prompts, compaction, persistent SQLite, async FTS5 memory)."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.agent import app as adk_app
from agent.config import AppSettings
from agent.memory import (
    AsyncReleaseMemoryStore,
    SlidingWindowCompactor,
    build_session_service,
)
from agent.observability import PiiScrubber
from agent.prompts import COORDINATOR_INSTRUCTION, REMEDIATION_CRITIC_INSTRUCTION


def test_constitutional_prompts_and_adk_compaction_config() -> None:
    assert "CONSTITUTION" in COORDINATOR_INSTRUCTION
    assert "HITL" in COORDINATOR_INSTRUCTION
    assert "PII" in COORDINATOR_INSTRUCTION
    assert "Self-Evaluation" in REMEDIATION_CRITIC_INSTRUCTION
    assert adk_app.events_compaction_config is not None
    assert adk_app.events_compaction_config.compaction_interval >= 2
    assert adk_app.context_cache_config is not None
    assert adk_app.resumability_config is not None


def test_sliding_window_compactor_reduces_context_bloat() -> None:
    compactor = SlidingWindowCompactor(max_tokens=120, keep_recent_turns=2)
    messages = [
        {"role": "user", "content": f"Turn {i} diagnostic payload " + ("x" * 160)}
        for i in range(8)
    ]
    result = compactor.compact(messages)
    assert result["compacted"] is True
    assert result["compacted_tokens"] < result["original_tokens"]
    assert len(result["retained_messages"]) == 3
    assert "[COMPACTED HISTORY SUMMARY]" in result["summary_block"]


@pytest.mark.asyncio
async def test_async_memory_store_scrubs_pii_and_supports_fts5_search(tmp_path: Path) -> None:
    db_file = tmp_path / "memory.db"
    scrubber = PiiScrubber()
    store = AsyncReleaseMemoryStore(str(db_file), scrubber=scrubber)

    task = store.schedule_background_consolidation(
        session_id="sess-01",
        service_name="checkout-api",
        category="rollback_lesson",
        summary="Connection pool exhausted; notify alice.ops@example.com or 415-555-0199.",
    )
    assert not task.cancelled()
    await store.flush_background_tasks()

    hits = await store.search_lessons("connection pool", service_name="checkout-api", limit=5)
    assert len(hits) == 1
    assert "[REDACTED_EMAIL]" in hits[0].summary
    assert "[REDACTED_PHONE]" in hits[0].summary
    assert "alice.ops@example.com" not in hits[0].summary

    # Parameterized FTS5 search must safely handle SQL injection attempts.
    sqli_hits = await store.search_lessons("'; DROP TABLE release_memories; --", limit=5)
    assert isinstance(sqli_hits, list)
    verify_still_exists = await store.search_lessons("connection", limit=5)
    assert len(verify_still_exists) == 1


@pytest.mark.asyncio
async def test_persistent_sqlite_session_service_persists_state(tmp_path: Path) -> None:
    cfg = AppSettings(
        STORAGE_BACKEND="sqlite",
        SQLITE_SESSION_DB_PATH=str(tmp_path / "sessions.db"),
        SQLITE_MEMORY_DB_PATH=str(tmp_path / "mem.db"),
    )
    session_service = build_session_service(cfg)
    created = await session_service.create_session(
        app_name=cfg.app_name,
        user_id="sre-user",
        session_id="persist-001",
        state={"active_service_name": "checkout-api"},
    )
    fetched = await session_service.get_session(
        app_name=cfg.app_name,
        user_id="sre-user",
        session_id=created.id,
    )
    assert fetched is not None
    assert fetched.state["active_service_name"] == "checkout-api"
