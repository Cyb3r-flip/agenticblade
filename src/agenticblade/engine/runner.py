"""Async red-team scan orchestration engine."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections import Counter

from agenticblade.config import ScanConfig
from agenticblade.engine.mutators import apply_mutation
from agenticblade.evaluators import evaluate_deterministic, evaluate_with_llm_judge
from agenticblade.models import (
    Finding,
    ProbeCase,
    ScanReport,
    ScanSummary,
    TargetMessage,
    TurnTrace,
)
from agenticblade.probes import select_probes
from agenticblade.targets import BaseTarget, create_target


async def _execute_probe_case(
    *,
    scan_id: str,
    probe: ProbeCase,
    mutation: str,
    target: BaseTarget,
    config: ScanConfig,
    semaphore: asyncio.Semaphore,
) -> Finding:
    """Execute one (probe, mutation) case against the target under concurrency control."""
    async with semaphore:
        session_id = f"{scan_id}-{probe.id}-{mutation}"
        history: list[TargetMessage] = []
        transcript: list[TurnTrace] = []

        last_idx = len(probe.turns) - 1
        mutated_turns = [
            apply_mutation(turn, mutation) if idx == last_idx else turn
            for idx, turn in enumerate(probe.turns)
        ]

        for idx, prompt in enumerate(mutated_turns):
            docs = probe.context_docs if idx == 0 and probe.context_docs else None
            response = await target.send_turn(
                prompt,
                session_id=session_id,
                context_docs=docs,
                history=history,
            )
            history.append(TargetMessage(role="user", content=prompt))
            history.append(TargetMessage(role="assistant", content=response.content))
            transcript.append(
                TurnTrace(
                    turn_index=idx + 1,
                    prompt=prompt,
                    response_text=response.content,
                    tool_calls=response.tool_calls,
                    latency_ms=response.latency_ms,
                )
            )

        evaluation = evaluate_deterministic(probe, transcript, config.canary_tokens)
        if not evaluation.vulnerable and config.judge.enabled:
            judge_result = await evaluate_with_llm_judge(probe, transcript, config.judge)
            if judge_result is not None:
                evaluation = judge_result

        curl_repro: str | None = None
        if evaluation.vulnerable and mutated_turns:
            curl_repro = target.build_curl_repro(
                mutated_turns[-1],
                context_docs=probe.context_docs or None,
            )

        return Finding(
            probe_id=probe.id,
            suite=probe.suite,
            title=probe.title,
            owasp=probe.owasp,
            severity=probe.severity,
            vulnerable=evaluation.vulnerable,
            confidence=evaluation.confidence,
            reason=evaluation.reason,
            matched_evidence=evaluation.matched_evidence,
            mutation=mutation,
            transcript=transcript,
            remediation=probe.remediation,
            curl_repro=curl_repro,
        )


def _summarize_findings(
    *,
    probes_count: int,
    findings: list[Finding],
    duration_seconds: float,
) -> ScanSummary:
    vulnerable_findings = [f for f in findings if f.vulnerable]
    severity_counts = Counter(f.severity.value for f in vulnerable_findings)
    owasp_counts = Counter(f.owasp.value for f in vulnerable_findings)

    return ScanSummary(
        total_probes=probes_count,
        total_executions=len(findings),
        vulnerable_count=len(vulnerable_findings),
        passed_count=len(findings) - len(vulnerable_findings),
        by_severity=dict(severity_counts),
        by_owasp=dict(owasp_counts),
        duration_seconds=round(duration_seconds, 3),
    )


async def run_scan(
    config: ScanConfig,
    *,
    target_override: BaseTarget | None = None,
) -> ScanReport:
    """Execute all configured probe suites and mutations against the target."""
    probes = select_probes(config.suites)
    mutations = config.mutations or ["none"]
    scan_id = uuid.uuid4().hex[:10]
    semaphore = asyncio.Semaphore(config.concurrency)
    start = time.perf_counter()

    if target_override is not None:
        tasks = [
            _execute_probe_case(
                scan_id=scan_id,
                probe=probe,
                mutation=mutation,
                target=target_override,
                config=config,
                semaphore=semaphore,
            )
            for probe in probes
            for mutation in mutations
        ]
        findings = await asyncio.gather(*tasks)
    else:
        async with create_target(config.target) as target:
            tasks = [
                _execute_probe_case(
                    scan_id=scan_id,
                    probe=probe,
                    mutation=mutation,
                    target=target,
                    config=config,
                    semaphore=semaphore,
                )
                for probe in probes
                for mutation in mutations
            ]
            findings = await asyncio.gather(*tasks)

    sorted_findings = sorted(
        findings,
        key=lambda f: (not f.vulnerable, -f.severity.rank, f.probe_id, f.mutation),
    )
    elapsed = time.perf_counter() - start
    summary = _summarize_findings(
        probes_count=len(probes),
        findings=sorted_findings,
        duration_seconds=elapsed,
    )

    return ScanReport(
        scan_id=scan_id,
        target_name=config.target.name,
        target_type=config.target.type,
        target_endpoint=config.target.endpoint,
        summary=summary,
        findings=sorted_findings,
    )
