# AGENTS.md — Meridian Release Guard Engineering Guide

## Project Purpose
**Meridian Release Guard** is a synthetic, public-safe reference implementation of a production-grade Google ADK multi-agent system for **Release Readiness, Canary Health Diagnostics, and Human-in-the-Loop (HITL) Rollback Governance**.

## Architectural Invariants
1. **Strict Schemas & Guided Errors**: Every tool validates inputs with strict Pydantic v2 models (`extra="forbid"`) and returns structured `GuidedErrorResponse` payloads with actionable recovery instructions rather than crashing.
2. **Multi-Agent Composition**:
   - `release_guard_coordinator` (`LlmAgent`, reasoning tier) orchestrates user requests and delegates complex release reviews to `release_governance_pipeline`.
   - `release_diagnostics_parallel_stage` (`ParallelAgent`, fast tier) concurrently executes telemetry analysis, policy compliance checks, and runbook retrieval.
   - `remediation_refinement_loop` (`LoopAgent`, mixed Pro/Flash tiers) drafts remediation plans and runs an independent self-evaluation critic until quality criteria pass.
   - `governed_action_executor` (`LlmAgent`, reasoning tier) handles HITL-gated rollbacks and stakeholder advisories.
3. **Strategic Model Routing**: Use `ModelRouter` (`agent/config.py`) to map high-volume deterministic extraction/critique tasks to the fast Flash tier and synthesis/remediation planning to the Pro reasoning tier.
4. **Context & Persistent Memory**:
   - `EventsCompactionConfig` + `ContextCacheConfig` configured on the ADK `App`.
   - Persistent session state via `DatabaseSessionService` (async SQLite) or `VertexAiSessionService`.
   - Non-blocking async memory consolidation via `after_agent_callback` writing PII-scrubbed insights into `AsyncReleaseMemoryStore` (SQLite FTS5) or Vertex AI Memory Bank.
5. **Observability, Guardrails & HITL**:
   - Structured JSON logs via `JsonLogFormatter` (never bare `print()`).
   - Intent vs. outcome tracking on every tool call (`before_tool_callback` / `after_tool_callback`).
   - OpenTelemetry distributed tracing (`agent/observability.py`).
   - Active PII redaction via Google Cloud DLP (with deterministic regex fallback) before logging and memory persistence.
   - High-stakes mutating tools (`execute_production_canary_rollback`, `publish_stakeholder_status_update`) MUST remain behind explicit HITL confirmation gates.
6. **Zero Hardcoded Secrets & Public Hygiene**:
   - Never hardcode API keys, credentials, or internal URLs.
   - Always run `python scripts/check_public_hygiene.py` and `pytest` before committing.

## Verification Commands
```bash
pytest -v
python evals/run_evals.py --mode deterministic
python scripts/check_public_hygiene.py
ruff check agent mcp_server evals scripts tests main.py
```
