"""Persistent session management, async long-term memory, and history compaction.

Implements all Context & Memory production patterns:
1. Persistent Session State: ADK ``DatabaseSessionService`` (async SQLite) with
   seamless switch to ``VertexAiSessionService`` when ``STORAGE_BACKEND=vertex``.
2. Long-Term Memory Store: ``AsyncReleaseMemoryStore`` backed by ``aiosqlite`` +
   SQLite FTS5 full-text search (strictly parameterized SQL) and optional
   ``VertexAiMemoryBankService`` integration.
3. Async Memory Operations: Non-blocking background consolidation via
   ``asyncio.create_task`` triggered from ``after_agent_callback`` so agent
   responses never block on memory extraction/persistence.
4. History Compaction: ADK ``EventsCompactionConfig`` + ``ContextCacheConfig``
   plus a deterministic ``SlidingWindowCompactor`` for token-budget control.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite
from google.adk.apps.app import ContextCacheConfig, EventsCompactionConfig
from google.adk.memory import (
    BaseMemoryService,
    InMemoryMemoryService,
    VertexAiMemoryBankService,
)
from google.adk.sessions import (
    BaseSessionService,
    DatabaseSessionService,
    InMemorySessionService,
    VertexAiSessionService,
)

from agent.config import AppSettings, get_settings
from agent.observability import PiiScrubber, get_pii_scrubber, traced_span

logger = logging.getLogger("meridian.memory")


@dataclass(frozen=True)
class MemoryRecord:
    """Single persisted operational lesson stored in long-term memory."""

    memory_id: int
    session_id: str
    service_name: str
    category: str
    summary: str
    created_at_utc: str


class AsyncReleaseMemoryStore:
    """Asynchronous SQLite + FTS5 long-term memory store with PII scrubbing.

    All SQL queries use strict parameter bindings (``?``) to prevent SQL
    injection, and all persisted content passes through ``PiiScrubber`` before
    touching disk.
    """

    def __init__(self, db_path: str, scrubber: PiiScrubber) -> None:
        self._db_path = db_path
        self._scrubber = scrubber
        self._initialized = False
        self._init_lock = asyncio.Lock()
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    async def initialize(self) -> None:
        """Create schema and FTS5 virtual table idempotently."""
        if self._initialized:
            return
        async with self._init_lock:
            if self._initialized:
                return
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
            async with aiosqlite.connect(self._db_path) as db:
                await db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS release_memories (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        service_name TEXT NOT NULL,
                        category TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        created_at_utc TEXT NOT NULL
                    )
                    """
                )
                await db.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS release_memories_fts
                    USING fts5(service_name, category, summary, content='release_memories', content_rowid='id')
                    """
                )
                await db.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS release_memories_ai
                    AFTER INSERT ON release_memories BEGIN
                        INSERT INTO release_memories_fts(rowid, service_name, category, summary)
                        VALUES (new.id, new.service_name, new.category, new.summary);
                    END
                    """
                )
                await db.commit()
            self._initialized = True

    async def store_lesson(
        self,
        *,
        session_id: str,
        service_name: str,
        category: str,
        summary: str,
    ) -> MemoryRecord:
        """Scrub PII and persist a release governance lesson asynchronously."""
        await self.initialize()
        scrubbed_summary = self._scrubber.scrub_text(summary).strip()
        scrubbed_service = self._scrubber.scrub_text(service_name).strip() or "general"
        created_at = datetime.now(UTC).isoformat()

        with traced_span(
            "memory.store_lesson",
            {"memory.service_name": scrubbed_service, "memory.category": category},
        ):
            async with aiosqlite.connect(self._db_path) as db:
                cursor = await db.execute(
                    """
                    INSERT INTO release_memories (session_id, service_name, category, summary, created_at_utc)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (session_id, scrubbed_service, category, scrubbed_summary, created_at),
                )
                await db.commit()
                memory_id = int(cursor.lastrowid or 0)

        logger.info(
            "Persisted scrubbed release lesson to async FTS5 memory store",
            extra={
                "event_type": "memory_persisted",
                "memory_id": memory_id,
                "service_name": scrubbed_service,
                "category": category,
            },
        )
        return MemoryRecord(
            memory_id=memory_id,
            session_id=session_id,
            service_name=scrubbed_service,
            category=category,
            summary=scrubbed_summary,
            created_at_utc=created_at,
        )

    def schedule_background_consolidation(
        self,
        *,
        session_id: str,
        service_name: str,
        category: str,
        summary: str,
    ) -> asyncio.Task[MemoryRecord]:
        """Fire-and-forget non-blocking background memory write task."""
        task = asyncio.create_task(
            self.store_lesson(
                session_id=session_id,
                service_name=service_name,
                category=category,
                summary=summary,
            ),
            name=f"memory-consolidate-{session_id[:12]}",
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    async def flush_background_tasks(self) -> None:
        """Await any in-flight background consolidation tasks cleanly."""
        if not self._pending_tasks:
            return
        await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)

    async def search_lessons(
        self,
        query: str,
        service_name: str | None = None,
        limit: int = 5,
    ) -> list[MemoryRecord]:
        """Retrieve relevant historical lessons via parameterized FTS5 search."""
        await self.initialize()
        tokens = re.findall(r"[A-Za-z0-9_-]{2,}", query)
        fts_query = " OR ".join(f'"{tok}"' for tok in tokens[:8]) if tokens else ""

        with traced_span(
            "memory.search_lessons",
            {"memory.query_tokens": len(tokens), "memory.service_filter": service_name or "all"},
        ):
            async with aiosqlite.connect(self._db_path) as db:
                if fts_query and service_name:
                    cursor = await db.execute(
                        """
                        SELECT m.id, m.session_id, m.service_name, m.category, m.summary, m.created_at_utc
                        FROM release_memories AS m
                        JOIN release_memories_fts AS f ON m.id = f.rowid
                        WHERE release_memories_fts MATCH ? AND m.service_name = ?
                        ORDER BY rank
                        LIMIT ?
                        """,
                        (fts_query, service_name, limit),
                    )
                elif fts_query:
                    cursor = await db.execute(
                        """
                        SELECT m.id, m.session_id, m.service_name, m.category, m.summary, m.created_at_utc
                        FROM release_memories AS m
                        JOIN release_memories_fts AS f ON m.id = f.rowid
                        WHERE release_memories_fts MATCH ?
                        ORDER BY rank
                        LIMIT ?
                        """,
                        (fts_query, limit),
                    )
                else:
                    cursor = await db.execute(
                        """
                        SELECT id, session_id, service_name, category, summary, created_at_utc
                        FROM release_memories
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    )
                rows = await cursor.fetchall()

        return [
            MemoryRecord(
                memory_id=int(row[0]),
                session_id=str(row[1]),
                service_name=str(row[2]),
                category=str(row[3]),
                summary=str(row[4]),
                created_at_utc=str(row[5]),
            )
            for row in rows
        ]


class SlidingWindowCompactor:
    """Deterministic token-budget sliding-window conversation history compactor.

    Complements ADK's native ``EventsCompactionConfig`` by providing predictable
    local token budgeting and summarization for long diagnostic sessions.
    """

    def __init__(self, max_tokens: int = 4000, keep_recent_turns: int = 4) -> None:
        self._max_tokens = max_tokens
        self._keep_recent_turns = keep_recent_turns

    @staticmethod
    def estimate_tokens(text: str) -> int:
        """Fast heuristic (~4 characters per token) for context budgeting."""
        return max(1, (len(text) + 3) // 4)

    def compact(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        """Compact older messages into a concise summary when over token budget.

        Args:
            messages: Ordered list of ``{"role": ..., "content": ...}`` dicts.

        Returns:
            Dict containing ``compacted`` bool, ``retained_messages``,
            ``summary_block``, and token count statistics.
        """
        total_tokens = sum(self.estimate_tokens(m.get("content", "")) for m in messages)
        if total_tokens <= self._max_tokens or len(messages) <= self._keep_recent_turns:
            return {
                "compacted": False,
                "original_tokens": total_tokens,
                "compacted_tokens": total_tokens,
                "summary_block": "",
                "retained_messages": list(messages),
            }

        older = messages[: -self._keep_recent_turns]
        recent = messages[-self._keep_recent_turns :]
        bullet_lines = []
        for idx, msg in enumerate(older, start=1):
            role = msg.get("role", "user")
            snippet = " ".join(msg.get("content", "").split())[:140]
            bullet_lines.append(f"- Turn {idx} ({role}): {snippet}")
        summary_block = (
            "[COMPACTED HISTORY SUMMARY]\n"
            + "\n".join(bullet_lines[-8:])
        )
        retained = [{"role": "system", "content": summary_block}, *recent]
        new_tokens = sum(self.estimate_tokens(m.get("content", "")) for m in retained)
        return {
            "compacted": True,
            "original_tokens": total_tokens,
            "compacted_tokens": new_tokens,
            "summary_block": summary_block,
            "retained_messages": retained,
        }


def build_events_compaction_config(settings: AppSettings | None = None) -> EventsCompactionConfig:
    """Create ADK native ``EventsCompactionConfig`` for automatic context pruning."""
    cfg = settings or get_settings()
    return EventsCompactionConfig(
        compaction_interval=cfg.compaction_interval,
        overlap_size=cfg.compaction_overlap_size,
        token_threshold=cfg.compaction_token_threshold,
        event_retention_size=cfg.compaction_retention_size,
    )


def build_context_cache_config(settings: AppSettings | None = None) -> ContextCacheConfig:
    """Create ADK native ``ContextCacheConfig`` to cache constitutional instructions."""
    cfg = settings or get_settings()
    return ContextCacheConfig(
        min_tokens=cfg.context_cache_min_tokens,
        ttl_seconds=cfg.context_cache_ttl_seconds,
    )


def build_session_service(settings: AppSettings | None = None) -> BaseSessionService:
    """Instantiate persistent session service (SQLite async DB or Vertex AI)."""
    cfg = settings or get_settings()
    if cfg.storage_backend == "vertex" and cfg.google_cloud_project and cfg.vertex_agent_engine_id:
        return VertexAiSessionService(
            project=cfg.google_cloud_project,
            location=cfg.google_cloud_location,
            agent_engine_id=cfg.vertex_agent_engine_id,
        )
    if cfg.storage_backend == "sqlite":
        cfg.ensure_data_dirs()
        db_url = f"sqlite+aiosqlite:///{Path(cfg.sqlite_session_db_path).resolve()}"
        return DatabaseSessionService(db_url=db_url)
    return InMemorySessionService()


def build_adk_memory_service(settings: AppSettings | None = None) -> BaseMemoryService:
    """Instantiate ADK memory service (Vertex AI Memory Bank in cloud, InMemory locally)."""
    cfg = settings or get_settings()
    if cfg.storage_backend == "vertex" and cfg.google_cloud_project and cfg.vertex_agent_engine_id:
        return VertexAiMemoryBankService(
            project=cfg.google_cloud_project,
            location=cfg.google_cloud_location,
            agent_engine_id=cfg.vertex_agent_engine_id,
        )
    return InMemoryMemoryService()


_MEMORY_STORE: AsyncReleaseMemoryStore | None = None


def get_memory_store(settings: AppSettings | None = None) -> AsyncReleaseMemoryStore:
    """Return singleton ``AsyncReleaseMemoryStore``."""
    global _MEMORY_STORE
    if _MEMORY_STORE is None:
        cfg = settings or get_settings()
        cfg.ensure_data_dirs()
        _MEMORY_STORE = AsyncReleaseMemoryStore(
            db_path=cfg.sqlite_memory_db_path,
            scrubber=get_pii_scrubber(cfg),
        )
    return _MEMORY_STORE
