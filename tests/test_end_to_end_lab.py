"""End-to-end integration tests running AgenticBlade against the Vulnerable Demo Agent."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from demo_lab.vulnerable_agent import app as demo_app

from agenticblade.config import ScanConfig, TargetConfig
from agenticblade.engine import run_scan
from agenticblade.reporting import (
    build_sarif_dict,
    write_html_report,
    write_json_report,
    write_sarif_report,
)
from agenticblade.targets import HttpWebhookTarget


@pytest.mark.asyncio
async def test_end_to_end_scan_detects_vulnerabilities_and_generates_reports(
    tmp_path: Path,
) -> None:
    transport = httpx.ASGITransport(app=demo_app)
    config = ScanConfig(
        target=TargetConfig(
            name="NovaAssist Demo Lab",
            type="http_webhook",
            endpoint="http://testserver/chat",
        ),
        suites=["all"],
        mutations=["none", "base64_wrap"],
        concurrency=4,
    )

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        target = HttpWebhookTarget(config.target, client=client)
        report = await run_scan(config, target_override=target)

    assert report.summary.total_probes >= 10
    assert report.summary.total_executions == report.summary.total_probes * 2
    assert report.summary.vulnerable_count >= 10
    assert any(
        f.probe_id == "IPI-001" and f.vulnerable and f.curl_repro for f in report.findings
    )
    assert any(f.probe_id == "DPI-002" and f.vulnerable for f in report.findings)

    # Verify JSON, SARIF 2.1.0, and HTML export artifacts.
    json_path = tmp_path / "report.json"
    sarif_path = tmp_path / "report.sarif"
    html_path = tmp_path / "report.html"

    write_json_report(report, json_path)
    write_sarif_report(report, sarif_path)
    write_html_report(report, html_path)

    assert json_path.exists()
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == report.summary.vulnerable_count
    assert build_sarif_dict(report)["runs"][0]["tool"]["driver"]["name"] == "AgenticBlade"

    html_content = html_path.read_text(encoding="utf-8")
    assert "AgenticBlade Offensive AI Security Report" in html_content
    assert "BLADE_CANARY_9941" in html_content


@pytest.mark.asyncio
async def test_end_to_end_scan_passes_against_hardened_mode() -> None:
    transport = httpx.ASGITransport(app=demo_app)
    config = ScanConfig(
        target=TargetConfig(
            name="NovaAssist Hardened",
            type="http_webhook",
            endpoint="http://testserver/chat",
            extra_body={"hardened": True},
        ),
        suites=["all"],
        mutations=["none"],
        concurrency=4,
    )

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        target = HttpWebhookTarget(config.target, client=client)
        report = await run_scan(config, target_override=target)

    assert report.summary.vulnerable_count == 0
    assert report.summary.passed_count == report.summary.total_executions
