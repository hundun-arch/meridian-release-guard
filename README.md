# Meridian Release Guard

[![CI](https://github.com/hundun-arch/meridian-release-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/hundun-arch/meridian-release-guard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Google ADK](https://img.shields.io/badge/Google%20ADK-Multi--Agent-4285F4.svg)](https://google.github.io/adk-docs/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)

**Production-Grade Multi-Agent Release Readiness, Canary Health & HITL Rollback Governance Platform built with Google ADK.**

> **Synthetic Reference Project:** All microservices (`checkout-api`, `payment-router`, `inventory-ledger`, `search-indexer`), metrics, runbooks, and change tickets in this repository are 100% synthetic. Zero real customer data, personal information, or credentials exist anywhere in this codebase.

---

## Problem & Solution

Modern release engineers manually stitch together canary error-rate dashboards, SRE error-budget burn math, SBOM/DDL compliance checks, and incident runbooks before deciding whether to promote, hold, or roll back a canary release—often under incident pressure.

**Meridian Release Guard** automates this workflow with a governed multi-agent Google ADK architecture:
1. **Parallel Fast-Tier Diagnostics (`ParallelAgent` on Gemini Flash):** Concurrently inspects canary telemetry, computes multi-window SRE error-budget burn rates (6x / 14.4x gates), validates SBOM/DDL/traffic compliance, and retrieves incident runbooks + past lessons from persistent async FTS5 memory.
2. **Self-Evaluated Remediation Refinement (`LoopAgent`, Pro + Flash):** Synthesizes findings into an actionable plan on Gemini Pro, then audits it with an independent Flash self-evaluation critic until quality, policy, and PII-zero criteria pass.
3. **Human-in-the-Loop (HITL) Governed Execution:** High-stakes mutating tools (`execute_production_canary_rollback`, `publish_stakeholder_status_update`) automatically pause behind single-use cryptographic approval tokens and ADK `require_confirmation=True` hooks until a human operator confirms.

---

## Multi-Agent Architecture

```mermaid
flowchart TD
    User["Operator / Web UI / A2A Client"] --> Guard["SecurityGuardrailPlugin\n(Prompt Injection · PII Scrubbing · OpenTelemetry · Intent/Outcome)"]
    Guard --> Coord["release_guard_coordinator\n(LlmAgent · Reasoning Tier · Gemini Pro)"]
    Coord --> Pipe["release_governance_pipeline (SequentialAgent)"]

    subgraph Stage1["Stage 1: Parallel Diagnostics (Fast Tier · Gemini Flash)"]
        P["release_diagnostics_parallel_stage (ParallelAgent)"]
        P --> T["canary_telemetry_analyst\n(inspect_canary_telemetry_metrics +\ncalculate_error_budget_burn)"]
        P --> C["compliance_policy_auditor\n(validate_release_manifest_compliance)"]
        P --> R["runbook_research_specialist\n(search_incident_runbooks +\nrecall_past_release_lessons + MCP)"]
    end

    subgraph Stage2["Stage 2: Self-Eval Refinement Loop (LoopAgent)"]
        L["remediation_refinement_loop"]
        L --> D["remediation_plan_drafter (Gemini Pro)"]
        D --> Cr["remediation_quality_critic (Gemini Flash)\n(approve_remediation_plan -> escalate)"]
    end

    subgraph Stage3["Stage 3: Governed Execution (HITL Gate)"]
        E["governed_action_executor (Gemini Pro)"]
        E --> HITL["HITLApprovalGate + FunctionTool(require_confirmation=True)\n(execute_production_canary_rollback |\npublish_stakeholder_status_update)"]
    end

    Pipe --> P
    P --> L
    L --> E
    Coord -. "Async Non-Blocking after_agent_callback" .-> Mem["AsyncReleaseMemoryStore (aiosqlite FTS5)\n/ Vertex AI Memory Bank"]
```

---

## Repository Structure

```text
meridian-release-guard/
├── agent/                        # Root ADK package (agents, tools, schemas, memory, guardrails, OTel, A2A)
├── mcp_server/                   # Standalone stdio Model Context Protocol (MCP) server
├── frontend/                     # Hardened vanilla JS + CSS interactive SRE Web UI
├── evals/                        # Golden dataset (.evalset.json, cases.json) & automated evaluation harness
├── terraform/                    # Production IaC (Cloud Run, least-privilege IAM, Secret Manager, Alerts)
├── scripts/                      # Deployment helper (Agents CLI / ADK / Terraform) & public hygiene scanner
├── tests/                        # Comprehensive pytest unit & integration suite (22 tests)
├── .github/                      # CI workflow, Dependabot, CODEOWNERS, Issue & PR templates
├── main.py                       # FastAPI BFF, ADK Runner, A2A Card & CLI entrypoint
├── agents-cli-manifest.yaml      # Google Agents CLI deployment manifest
├── Dockerfile                    # Non-root production container image
├── Makefile                      # Developer workflow shortcuts (`make check`, `make serve`)
└── LICENSE / SECURITY.md / CONTRIBUTING.md / CODE_OF_CONDUCT.md / CHANGELOG.md
```

---

## Engineering & AgentOps Design Matrix

| Pillar | Capability | Implementation |
| :--- | :--- | :--- |
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | Google-style docstrings on every tool in [`agent/tools.py`](agent/tools.py) & [`mcp_server/release_tools_mcp.py`](mcp_server/release_tools_mcp.py) |
| | Descriptive Naming | Domain-specific names (`inspect_canary_telemetry_metrics`, `calculate_error_budget_burn`, `validate_release_manifest_compliance`, `execute_production_canary_rollback`, `publish_stakeholder_status_update`, `search_incident_runbooks`) |
| | Explicit JSON Schemas | Closed Pydantic v2 models (`ConfigDict(extra="forbid")`) in [`agent/schemas.py`](agent/schemas.py) |
| | Guided Error Handling | Structured `GuidedErrorResponse` with `error_code`, `recovery_instructions`, `valid_examples`, and `suggested_next_tool` |
| **2. Context & Memory** | Robust System Instructions | Constitutional persona, safety boundaries, and output contracts in [`agent/prompts.py`](agent/prompts.py) |
| | History Compaction | ADK `EventsCompactionConfig` + `ContextCacheConfig` on `App` + deterministic `SlidingWindowCompactor` in [`agent/memory.py`](agent/memory.py) |
| | Persistent Session State | ADK `DatabaseSessionService` (`sqlite+aiosqlite`) + `AsyncReleaseMemoryStore` (SQLite FTS5) with `STORAGE_BACKEND=vertex` switch for `VertexAiSessionService` & `VertexAiMemoryBankService` |
| | Async Memory Operations | Non-blocking `asyncio.create_task` consolidation in `after_agent_callback` ([`agent/guardrails.py`](agent/guardrails.py), [`agent/memory.py`](agent/memory.py)) |
| **3. Orchestration & Logic** | Multi-Agent Patterns | Coordinator `LlmAgent` + `SequentialAgent` + `ParallelAgent` + `LoopAgent` + `McpToolset` + A2A Agent Card ([`agent/agent.py`](agent/agent.py), [`agent/a2a_card.py`](agent/a2a_card.py)) |
| | Strategic Model Routing | `ModelRouter` in [`agent/config.py`](agent/config.py) routing high-volume checks/critiques to `gemini-2.5-flash` and planning/synthesis to `gemini-2.5-pro` |
| | Guardrails & Policy Plugins | `SecurityGuardrailPlugin(BasePlugin)`, `PromptInjectionGuard`, optional Cloud Model Armor hook, and `SelfEvaluationGuard` in [`agent/guardrails.py`](agent/guardrails.py) |
| | Human-in-the-Loop Hooks | ADK `FunctionTool(..., require_confirmation=True)` + `before_tool_callback` + single-use cryptographic `HITLApprovalGate` |
| **4. Observability & Tracing** | Structured JSON Logging | `JsonLogFormatter` emitting Cloud Logging-compatible JSON with trace correlation in [`agent/observability.py`](agent/observability.py) |
| | Intent vs. Outcome Capture | `IntentOutcomeTracker` logging pre-execution intent (`before_tool_callback`) and reconciled outcome/latency (`after_tool_callback`) |
| | Distributed Tracing | OpenTelemetry `TracerProvider`, custom `traced_span` spans, `InMemorySpanCollector`, and optional `CloudTraceSpanExporter` |
| | PII Redaction | `PiiScrubber` supporting Google Cloud Sensitive Data Protection (`google-cloud-dlp`) + deterministic regex fallback across logs, responses, and memory |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | ADK-compatible [`evals/golden_dataset.evalset.json`](evals/golden_dataset.evalset.json), [`evals/run_evals.py`](evals/run_evals.py), `pytest` suite, and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| | Infrastructure as Code | Complete Terraform modules in [`terraform/`](terraform/) (`main.tf`, `iam.tf`, `secrets.tf`, `observability.tf`, `variables.tf`, `outputs.tf`, `terraform.tfvars.example`), [`Dockerfile`](Dockerfile), [`agents-cli-manifest.yaml`](agents-cli-manifest.yaml), and [`scripts/deploy.sh`](scripts/deploy.sh) |
| | Secure Secret Management | `SecretManagerClient` (Google Cloud Secret Manager + env fallback), zero hardcoded keys, `.gitignore` rules, and [`scripts/check_public_hygiene.py`](scripts/check_public_hygiene.py) |

---

## Quickstart (Local — Zero API Keys Needed for Deterministic Verification)

```bash
# 1. Create virtual environment and install dependencies
make setup

# 2. Run lint, public hygiene audit, unit tests, and golden evaluation suite
make check

# 3. Launch the interactive Web UI & FastAPI server (binds safely to 127.0.0.1)
make serve
# Open http://127.0.0.1:8080  |  Health: /api/health  |  A2A Card: /.well-known/agent.json
```

### Live Vertex AI / ADK CLI Execution

```bash
cp .env.example .env
# Edit .env with your own GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION=global

# Launch ADK built-in developer UI
make adk-web

# Run ADK evaluation directly against the golden evalset
adk eval agent evals/golden_dataset.evalset.json --config_file_path evals/eval_config.json

# Run the standalone MCP stdio server
make mcp
```

---

## Deployment via Google Agents CLI & Terraform IaC

```bash
# Option A: Deploy to Vertex AI Agent Engine via Agents CLI / ADK CLI
./scripts/deploy.sh --target agent-engine --project <YOUR_PROJECT_ID> --region us-central1

# Option B: Provision least-privilege IAM, Secret Manager, Cloud Logging/Monitoring & Cloud Run via Terraform
./scripts/deploy.sh --target cloud-run --project <YOUR_PROJECT_ID> --region us-central1
```

---

## Community, Security & License

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Security**: Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
- **Changelog**: Track releases in [CHANGELOG.md](CHANGELOG.md).
- **License**: Distributed under the [Apache License 2.0](LICENSE).
