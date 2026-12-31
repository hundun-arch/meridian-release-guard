# Changelog

All notable changes to **Meridian Release Guard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-31

### Added
- **Multi-Agent ADK Architecture**: Coordinator (`LlmAgent`), Parallel Diagnostics (`ParallelAgent`), Self-Evaluated Remediation Loop (`LoopAgent`), and Sequential Governance Pipeline (`SequentialAgent`) with strategic Flash vs. Pro model routing (`ModelRouter`).
- **Strict Tool Contracts & MCP**: 8 domain-specific tools with Pydantic v2 `extra="forbid"` schemas, Google-style docstrings, `GuidedErrorResponse` recovery payloads, standalone stdio MCP server (`mcp_server/release_tools_mcp.py`), and A2A Agent Card (`/.well-known/agent.json`).
- **Context & Persistent Async Memory**: ADK `EventsCompactionConfig`, `ContextCacheConfig`, deterministic `SlidingWindowCompactor`, `DatabaseSessionService` (`sqlite+aiosqlite`) / `VertexAiSessionService` switch, and non-blocking async FTS5 memory store (`AsyncReleaseMemoryStore`).
- **Security, Observability & HITL**: `SecurityGuardrailPlugin`, `PromptInjectionGuard`, `SelfEvaluationGuard`, single-use cryptographic `HITLApprovalGate`, structured `JsonLogFormatter`, `IntentOutcomeTracker`, OpenTelemetry distributed tracing, and `PiiScrubber` (Cloud DLP + regex).
- **Interactive Hardened Web Console**: FastAPI BFF + vanilla JS UI with strict CSP, security headers, `/api/health`, `/api/chat`, `/api/approvals/{id}/decide`, and `/api/observability`.
- **IaC, Evals & Open-Source Governance**: Top-level `terraform/` modules, `Dockerfile`, `agents-cli-manifest.yaml`, Golden Dataset evaluation harness (`evals/`), 22-test `pytest` suite, GitHub Actions CI, Dependabot, pre-commit hooks, Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, and Issue/PR templates.
