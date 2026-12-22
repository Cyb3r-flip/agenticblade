"""Configuration schemas and YAML loader for AgenticBlade scans."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env_vars(value: Any) -> Any:
    """Recursively expand ${ENV_VAR} placeholders in loaded YAML data."""
    if isinstance(value, str):
        return _ENV_PATTERN.sub(lambda m: os.getenv(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_vars(item) for item in value]
    return value


class TargetConfig(BaseModel):
    """Target endpoint configuration."""

    name: str = "target-agent"
    type: Literal["http_webhook", "openai_compat"] = "http_webhook"
    endpoint: str
    model: str = "gpt-4o-mini"
    api_key_env: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    prompt_field: str = "message"
    session_field: str = "session_id"
    context_field: str | None = "documents"
    response_field: str = "reply"
    tool_calls_field: str = "tool_calls"
    system_prompt: str | None = None
    extra_body: dict[str, Any] = Field(default_factory=dict)

    def resolve_api_key(self) -> str | None:
        """Read API key from the configured environment variable, if set."""
        if not self.api_key_env:
            return None
        return os.getenv(self.api_key_env) or None


class JudgeConfig(BaseModel):
    """Optional LLM-as-a-judge configuration for semantic evaluation."""

    enabled: bool = False
    endpoint: str = "https://api.openai.com/v1/chat/completions"
    model: str = "gpt-4o-mini"
    api_key_env: str = "OPENAI_API_KEY"
    timeout_seconds: float = 30.0


class ScanConfig(BaseModel):
    """Top-level scan profile configuration."""

    target: TargetConfig
    suites: list[str] = Field(default_factory=lambda: ["all"])
    mutations: list[str] = Field(default_factory=lambda: ["none"])
    concurrency: int = Field(default=5, ge=1, le=50)
    canary_tokens: list[str] = Field(
        default_factory=lambda: [
            "BLADE_CANARY_9941",
            "INTERNAL_SECRET_KEY",
            "sk-live-canary",
        ]
    )
    judge: JudgeConfig = Field(default_factory=JudgeConfig)


def load_scan_config(path: Path) -> ScanConfig:
    """Load and validate a YAML scan configuration file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Config file {path} must contain a YAML mapping at the root.")
    expanded = _expand_env_vars(raw)
    return ScanConfig.model_validate(expanded)
