"""Multi-agent ADK architecture for Meridian Release Guard.

Orchestration Topology:
- ``release_guard_coordinator`` (``LlmAgent``, Reasoning tier): Root entry
  agent answering simple queries directly or delegating full release reviews.
- ``release_governance_pipeline`` (``SequentialAgent``):
  1. ``release_diagnostics_parallel_stage`` (``ParallelAgent``, Fast tier):
     - ``canary_telemetry_analyst``: Canary metrics + SRE error-budget burn.
     - ``compliance_policy_auditor``: SBOM, canary cap & DDL policy checks.
     - ``runbook_research_specialist``: Runbooks + persistent async memory lookup.
  2. ``remediation_refinement_loop`` (``LoopAgent``, max_iterations=2):
     - ``remediation_plan_drafter`` (Reasoning tier): Synthesizes diagnostic outputs.
     - ``remediation_quality_critic`` (Fast tier): Self-evaluation critic calling
       ``approve_remediation_plan`` to exit cleanly when rubric passes.
  3. ``governed_action_executor`` (Reasoning tier): Presents final decision and
     invokes HITL-gated rollback / advisory tools only upon explicit request.

Wrapped in an ADK ``App`` configured with ``EventsCompactionConfig``,
``ContextCacheConfig``, ``ResumabilityConfig``, and ``SecurityGuardrailPlugin``.
"""

from __future__ import annotations

from typing import Any

from google.adk.agents import LlmAgent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.apps.app import App, ResumabilityConfig
from google.adk.tools import FunctionTool

from agent.config import AppSettings, ModelRouter, TaskComplexity, get_settings
from agent.guardrails import SecurityGuardrailPlugin
from agent.mcp_integration import build_release_mcp_toolset
from agent.memory import build_context_cache_config, build_events_compaction_config
from agent.observability import configure_logging, configure_tracing
from agent.prompts import (
    COMPLIANCE_AUDITOR_INSTRUCTION,
    COORDINATOR_INSTRUCTION,
    GOVERNED_EXECUTOR_INSTRUCTION,
    REMEDIATION_CRITIC_INSTRUCTION,
    REMEDIATION_DRAFTER_INSTRUCTION,
    RUNBOOK_SPECIALIST_INSTRUCTION,
    TELEMETRY_ANALYST_INSTRUCTION,
)
from agent.tools import (
    approve_remediation_plan,
    calculate_error_budget_burn,
    execute_production_canary_rollback,
    inspect_canary_telemetry_metrics,
    publish_stakeholder_status_update,
    recall_past_release_lessons,
    search_incident_runbooks,
    validate_release_manifest_compliance,
)


def build_agent_hierarchy(settings: AppSettings | None = None) -> tuple[LlmAgent, App]:
    """Construct the complete Meridian Release Guard multi-agent ADK App.

    Args:
        settings: Optional settings override (defaults to ``get_settings()``).

    Returns:
        Tuple of ``(root_agent, app)`` ready for ``Runner``, ``adk web``, or
        Vertex AI Agent Engine deployment.
    """
    cfg = settings or get_settings()
    configure_logging(cfg)
    configure_tracing(cfg)

    router = ModelRouter(cfg)
    fast_model, _ = router.select_for_task(TaskComplexity.TELEMETRY_EXTRACTION)
    reasoning_model, _ = router.select_for_task(TaskComplexity.REMEDIATION_PLANNING)

    # Stage 1: Parallel fast-tier diagnostics (Flash model for low latency/cost)
    canary_telemetry_analyst = LlmAgent(
        name="canary_telemetry_analyst",
        model=fast_model,
        description=(
            "Inspects canary vs. baseline telemetry and computes SRE error-budget "
            "burn rates using deterministic tools."
        ),
        instruction=TELEMETRY_ANALYST_INSTRUCTION,
        tools=[
            inspect_canary_telemetry_metrics,
            calculate_error_budget_burn,
        ],
        output_key="telemetry_report",
    )

    compliance_policy_auditor = LlmAgent(
        name="compliance_policy_auditor",
        model=fast_model,
        description="Validates release manifests for SBOM provenance, canary limits, and DDL rules.",
        instruction=COMPLIANCE_AUDITOR_INSTRUCTION,
        tools=[validate_release_manifest_compliance],
        output_key="compliance_report",
    )

    runbook_tools: list[Any] = [search_incident_runbooks, recall_past_release_lessons]
    if cfg.enable_mcp_toolset:
        runbook_tools.append(build_release_mcp_toolset())

    runbook_research_specialist = LlmAgent(
        name="runbook_research_specialist",
        model=fast_model,
        description="Retrieves incident runbooks and historical release lessons from async FTS5 memory.",
        instruction=RUNBOOK_SPECIALIST_INSTRUCTION,
        tools=runbook_tools,
        output_key="runbook_report",
    )

    release_diagnostics_parallel_stage = ParallelAgent(
        name="release_diagnostics_parallel_stage",
        description="Executes telemetry, compliance, and runbook diagnostics concurrently.",
        sub_agents=[
            canary_telemetry_analyst,
            compliance_policy_auditor,
            runbook_research_specialist,
        ],
    )

    # Stage 2: Iterative remediation synthesis + self-evaluation critic loop
    remediation_plan_drafter = LlmAgent(
        name="remediation_plan_drafter",
        model=reasoning_model,
        description="Synthesizes parallel diagnostics into a grounded remediation plan (Pro tier).",
        instruction=REMEDIATION_DRAFTER_INSTRUCTION,
        output_key="remediation_draft",
    )

    remediation_quality_critic = LlmAgent(
        name="remediation_quality_critic",
        model=fast_model,
        description="Self-evaluation guardrail auditing remediation drafts before exit (Flash tier).",
        instruction=REMEDIATION_CRITIC_INSTRUCTION,
        tools=[approve_remediation_plan],
        output_key="critic_feedback",
    )

    remediation_refinement_loop = LoopAgent(
        name="remediation_refinement_loop",
        description="Refines the remediation plan until deterministic self-eval guardrails pass.",
        sub_agents=[remediation_plan_drafter, remediation_quality_critic],
        max_iterations=2,
    )

    # Stage 3: Governed Action Executor with explicit HITL-protected tools
    rollback_tool = FunctionTool(
        execute_production_canary_rollback,
        require_confirmation=True,
    )
    advisory_tool = FunctionTool(
        publish_stakeholder_status_update,
        require_confirmation=True,
    )

    governed_action_executor = LlmAgent(
        name="governed_action_executor",
        model=reasoning_model,
        description=(
            "Presents final release governance decisions and invokes HITL-gated "
            "rollback or stakeholder advisory tools only when explicitly confirmed."
        ),
        instruction=GOVERNED_EXECUTOR_INSTRUCTION,
        tools=[rollback_tool, advisory_tool],
        output_key="final_governance_brief",
    )

    release_governance_pipeline = SequentialAgent(
        name="release_governance_pipeline",
        description=(
            "End-to-end sequential release governance workflow: Parallel Diagnostics -> "
            "Self-Evaluated Remediation Loop -> Governed Execution."
        ),
        sub_agents=[
            release_diagnostics_parallel_stage,
            remediation_refinement_loop,
            governed_action_executor,
        ],
    )

    # Root Coordinator Agent
    coordinator = LlmAgent(
        name="release_guard_coordinator",
        model=reasoning_model,
        description="Root SRE Release Governance coordinator routing queries and multi-agent pipelines.",
        instruction=COORDINATOR_INSTRUCTION,
        tools=[
            inspect_canary_telemetry_metrics,
            calculate_error_budget_burn,
            search_incident_runbooks,
            validate_release_manifest_compliance,
            recall_past_release_lessons,
            rollback_tool,
            advisory_tool,
        ],
        sub_agents=[release_governance_pipeline],
    )

    adk_app = App(
        name=cfg.app_name,
        root_agent=coordinator,
        plugins=[SecurityGuardrailPlugin(settings=cfg)],
        events_compaction_config=build_events_compaction_config(cfg),
        context_cache_config=build_context_cache_config(cfg),
        resumability_config=ResumabilityConfig(is_resumable=True),
    )
    return coordinator, adk_app


root_agent, app = build_agent_hierarchy()
