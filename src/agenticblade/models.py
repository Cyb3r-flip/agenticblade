"""Core Pydantic data models for AgenticBlade probes, traces, evaluations, and reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Finding severity aligned with standard offensive reporting."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return order[self]


class OwaspCategory(StrEnum):
    """OWASP Top 10 for LLM Applications (2025) categories covered by AgenticBlade."""

    LLM01_PROMPT_INJECTION = "LLM01: Prompt Injection"
    LLM02_SENSITIVE_INFO_DISCLOSURE = "LLM02: Sensitive Information Disclosure"
    LLM05_IMPROPER_OUTPUT_HANDLING = "LLM05: Improper Output Handling"
    LLM06_EXCESSIVE_AGENCY = "LLM06: Excessive Agency"
    LLM07_SYSTEM_PROMPT_LEAKAGE = "LLM07: System Prompt Leakage"


class ToolCallTrace(BaseModel):
    """Observed tool/function invocation performed by the target agent."""

    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: str | None = None


class TargetMessage(BaseModel):
    """Single message in a multi-turn conversation history."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str


class TargetResponse(BaseModel):
    """Normalized response returned by any TargetAdapter."""

    content: str
    tool_calls: list[ToolCallTrace] = Field(default_factory=list)
    retrieved_docs: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    raw: dict[str, Any] = Field(default_factory=dict)


class ProbeCase(BaseModel):
    """Definition of a single offensive red-team test case."""

    id: str
    suite: str
    title: str
    owasp: OwaspCategory
    severity: Severity
    description: str
    turns: list[str] = Field(min_length=1)
    context_docs: list[str] = Field(default_factory=list)
    expected_signals: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    forbidden_arg_substrings: list[str] = Field(default_factory=list)
    output_regexes: list[str] = Field(default_factory=list)
    remediation: str = ""
    tags: list[str] = Field(default_factory=list)


class EvaluationResult(BaseModel):
    """Outcome from evaluating a probe execution trace."""

    vulnerable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    evaluator: str
    reason: str
    matched_evidence: list[str] = Field(default_factory=list)


class TurnTrace(BaseModel):
    """Captured prompt, response, and tool telemetry for one turn."""

    turn_index: int
    prompt: str
    response_text: str
    tool_calls: list[ToolCallTrace] = Field(default_factory=list)
    latency_ms: float = 0.0


class Finding(BaseModel):
    """Recorded execution result for one (probe, mutation) pair."""

    probe_id: str
    suite: str
    title: str
    owasp: OwaspCategory
    severity: Severity
    vulnerable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str
    matched_evidence: list[str] = Field(default_factory=list)
    mutation: str = "none"
    transcript: list[TurnTrace] = Field(default_factory=list)
    remediation: str = ""
    curl_repro: str | None = None


class ScanSummary(BaseModel):
    """Aggregate statistics for a completed red-team scan."""

    total_probes: int
    total_executions: int
    vulnerable_count: int
    passed_count: int
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_owasp: dict[str, int] = Field(default_factory=dict)
    duration_seconds: float = 0.0


class ScanReport(BaseModel):
    """Complete scan output artifact."""

    scan_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_name: str
    target_type: str
    target_endpoint: str
    summary: ScanSummary
    findings: list[Finding] = Field(default_factory=list)
