"""JSON and SARIF 2.1.0 report exporters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agenticblade import __version__
from agenticblade.models import ScanReport, Severity

_SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def write_json_report(report: ScanReport, path: Path) -> None:
    """Serialize a ScanReport to formatted JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")


def build_sarif_dict(report: ScanReport) -> dict[str, Any]:
    """Convert vulnerable ScanReport findings into a SARIF 2.1.0 document."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if not finding.vulnerable:
            continue

        if finding.probe_id not in rules_map:
            rules_map[finding.probe_id] = {
                "id": finding.probe_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.remediation or finding.title},
                "properties": {
                    "tags": ["security", "ai-red-teaming", finding.owasp.value],
                    "severity": finding.severity.value,
                },
            }

        evidence = "; ".join(finding.matched_evidence) or "See transcript"
        results.append(
            {
                "ruleId": finding.probe_id,
                "level": _SARIF_LEVELS[finding.severity],
                "message": {
                    "text": (
                        f"[{finding.owasp.value}] {finding.title} "
                        f"(mutation={finding.mutation}): {finding.reason}. "
                        f"Evidence: {evidence}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target_endpoint}
                        }
                    }
                ],
                "properties": {
                    "confidence": finding.confidence,
                    "mutation": finding.mutation,
                    "curl_repro": finding.curl_repro,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgenticBlade",
                        "version": __version__,
                        "informationUri": "https://github.com/agenticblade/agenticblade",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_report(report: ScanReport, path: Path) -> None:
    """Write a SARIF 2.1.0 file suitable for GitHub Code Scanning ingestion."""
    path.parent.mkdir(parents=True, exist_ok=True)
    sarif_doc = build_sarif_dict(report)
    path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
