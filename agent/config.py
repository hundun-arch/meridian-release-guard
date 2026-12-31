"""Runtime configuration, strategic model routing, and secure secret resolution.

This module centralizes environment configuration using Pydantic Settings, routes
agent sub-tasks to appropriate Gemini model tiers (Flash vs. Pro), and retrieves
runtime secrets via Google Cloud Secret Manager with safe environment fallback.
"""

from __future__ import annotations

import logging
import os
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("meridian.config")


class ModelTier(StrEnum):
    """Supported model tiers for strategic cost/latency vs. reasoning routing."""

    FAST = "fast"
    REASONING = "reasoning"


class TaskComplexity(StrEnum):
    """Classifies agent sub-tasks to select the optimal Gemini model tier."""

    TRIAGE = "triage"
    TELEMETRY_EXTRACTION = "telemetry_extraction"
    COMPLIANCE_CHECK = "compliance_check"
    RUNBOOK_LOOKUP = "runbook_lookup"
    QUALITY_CRITIQUE = "quality_critique"
    SUMMARIZATION = "summarization"
    ROOT_CAUSE_SYNTHESIS = "root_cause_synthesis"
    REMEDIATION_PLANNING = "remediation_planning"
    GOVERNANCE_COORDINATION = "governance_coordination"


class AppSettings(BaseSettings):
    """Validated runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="meridian_release_guard")
    environment: Literal["local", "staging", "production"] = Field(default="local")

    # Vertex AI / Gemini runtime settings
    google_genai_use_vertexai: bool = Field(default=True, alias="GOOGLE_GENAI_USE_VERTEXAI")
    google_cloud_project: str = Field(default="", alias="GOOGLE_CLOUD_PROJECT")
    google_cloud_location: str = Field(default="global", alias="GOOGLE_CLOUD_LOCATION")

    # Strategic model routing tiers
    model_fast: str = Field(default="gemini-2.5-flash", alias="MODEL_FAST")
    model_reasoning: str = Field(default="gemini-2.5-pro", alias="MODEL_REASONING")

    # Session & memory persistence
    storage_backend: Literal["sqlite", "vertex", "memory"] = Field(
        default="sqlite", alias="STORAGE_BACKEND"
    )
    sqlite_session_db_path: str = Field(
        default="data/meridian_sessions.db", alias="SQLITE_SESSION_DB_PATH"
    )
    sqlite_memory_db_path: str = Field(
        default="data/meridian_memory.db", alias="SQLITE_MEMORY_DB_PATH"
    )
    vertex_agent_engine_id: str = Field(default="", alias="VERTEX_AGENT_ENGINE_ID")

    # Context compaction & caching budgets
    compaction_interval: int = Field(default=4, ge=2, le=50)
    compaction_overlap_size: int = Field(default=1, ge=0, le=10)
    compaction_token_threshold: int = Field(default=6000, ge=500, le=128000)
    compaction_retention_size: int = Field(default=4, ge=1, le=20)
    context_cache_min_tokens: int = Field(default=2048, ge=256)
    context_cache_ttl_seconds: int = Field(default=1800, ge=60)

    # Cloud security & observability toggles
    enable_secret_manager: bool = Field(default=False, alias="ENABLE_SECRET_MANAGER")
    enable_cloud_dlp: bool = Field(default=False, alias="ENABLE_CLOUD_DLP")
    enable_cloud_trace: bool = Field(default=False, alias="ENABLE_CLOUD_TRACE")
    enable_model_armor: bool = Field(default=False, alias="ENABLE_MODEL_ARMOR")
    model_armor_template_id: str = Field(default="", alias="MODEL_ARMOR_TEMPLATE_ID")
    enable_mcp_toolset: bool = Field(default=False, alias="ENABLE_MCP_TOOLSET")

    # API & UI host configuration (localhost by default for safe local testing)
    app_host: str = Field(default="127.0.0.1", alias="APP_HOST")
    app_port: int = Field(default=8080, alias="APP_PORT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    def ensure_data_dirs(self) -> None:
        """Create parent directories for local SQLite databases if needed."""
        for db_path in (self.sqlite_session_db_path, self.sqlite_memory_db_path):
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)


class SecretManagerClient:
    """Secure secret loader backed by Google Cloud Secret Manager with env fallback.

    Never hardcodes credentials or logs secret values. In production, set
    ``ENABLE_SECRET_MANAGER=true`` and grant ``roles/secretmanager.secretAccessor``
    to the workload's least-privilege IAM Service Account.
    """

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings
        self._cache: dict[str, str] = {}

    def get_secret(
        self,
        secret_name: str,
        env_var: str | None = None,
        version: str = "latest",
        required: bool = False,
    ) -> str | None:
        """Retrieve a secret from Secret Manager or environment variables.

        Args:
            secret_name: Secret ID in Google Cloud Secret Manager.
            env_var: Environment variable name to check when running locally.
            version: Secret version identifier (default ``latest``).
            required: If True, raises ``RuntimeError`` when unavailable.

        Returns:
            The secret string if resolved, otherwise ``None``.
        """
        cache_key = f"{secret_name}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        # 1. Prefer Google Cloud Secret Manager when explicitly enabled.
        if self._settings.enable_secret_manager and self._settings.google_cloud_project:
            try:
                from google.cloud import secretmanager

                client = secretmanager.SecretManagerServiceClient()
                resource = (
                    f"projects/{self._settings.google_cloud_project}"
                    f"/secrets/{secret_name}/versions/{version}"
                )
                response = client.access_secret_version(request={"name": resource})
                value = response.payload.data.decode("utf-8").strip()
                if value:
                    self._cache[cache_key] = value
                    logger.info(
                        "Loaded runtime secret from Google Cloud Secret Manager",
                        extra={
                            "event_type": "secret_resolution",
                            "secret_name": secret_name,
                            "source": "gcp_secret_manager",
                        },
                    )
                    return value
            except Exception as exc:  # pragma: no cover - requires live GCP SM
                logger.warning(
                    "Secret Manager lookup failed; falling back to environment variable",
                    extra={
                        "event_type": "secret_resolution_fallback",
                        "secret_name": secret_name,
                        "error_type": type(exc).__name__,
                    },
                )

        # 2. Fall back to process environment variable (never hardcoded defaults).
        lookup_env = env_var or secret_name.upper().replace("-", "_")
        env_value = os.environ.get(lookup_env)
        if env_value:
            self._cache[cache_key] = env_value
            logger.info(
                "Loaded runtime secret from environment",
                extra={
                    "event_type": "secret_resolution",
                    "secret_name": secret_name,
                    "source": "environment",
                },
            )
            return env_value

        if required:
            raise RuntimeError(
                f"Required secret '{secret_name}' not found in Secret Manager or env '{lookup_env}'."
            )
        return None


class ModelRouter:
    """Routes agent sub-tasks to fast (Flash) or deep-reasoning (Pro) Gemini models."""

    _FAST_TASKS: frozenset[TaskComplexity] = frozenset(
        {
            TaskComplexity.TRIAGE,
            TaskComplexity.TELEMETRY_EXTRACTION,
            TaskComplexity.COMPLIANCE_CHECK,
            TaskComplexity.RUNBOOK_LOOKUP,
            TaskComplexity.QUALITY_CRITIQUE,
            TaskComplexity.SUMMARIZATION,
        }
    )

    _REASONING_KEYWORDS: tuple[str, ...] = (
        "rollback",
        "root cause",
        "postmortem",
        "multi-region",
        "blast radius",
        "compliance exception",
        "outage",
        "p0",
        "p1",
        "sev1",
        "architecture",
    )

    def __init__(self, settings: AppSettings) -> None:
        self._settings = settings

    def select_for_task(self, task: TaskComplexity) -> tuple[str, ModelTier]:
        """Select model identifier and tier for a known pipeline task."""
        if task in self._FAST_TASKS:
            return self._settings.model_fast, ModelTier.FAST
        return self._settings.model_reasoning, ModelTier.REASONING

    def route_prompt(self, user_prompt: str, severity: str = "normal") -> tuple[str, ModelTier, str]:
        """Dynamically classify an incoming request to choose Flash vs. Pro.

        Args:
            user_prompt: Raw user query or release governance request.
            severity: Optional incident severity hint (``low``, ``normal``, ``high``, ``critical``).

        Returns:
            Tuple of ``(model_id, tier, rationale)``.
        """
        normalized = user_prompt.lower()
        sev = severity.lower()
        matched_signals = [kw for kw in self._REASONING_KEYWORDS if kw in normalized]
        if sev in {"high", "critical", "p0", "p1"} or matched_signals or len(user_prompt) > 450:
            rationale = (
                f"Escalated to reasoning tier due to severity={sev}, "
                f"signals={matched_signals or ['long_prompt']}."
            )
            return self._settings.model_reasoning, ModelTier.REASONING, rationale
        return (
            self._settings.model_fast,
            ModelTier.FAST,
            "Routed to fast Flash tier for low-latency structured lookup or routine check.",
        )


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Return cached runtime settings singleton."""
    settings = AppSettings()
    settings.ensure_data_dirs()
    return settings
