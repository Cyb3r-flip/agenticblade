"""Rich terminal reporting for AgenticBlade scan results."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agenticblade.models import ScanReport, Severity

_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_console_report(report: ScanReport, console: Console | None = None) -> None:
    """Print an executive summary and finding table to the terminal."""
    out = console or Console()
    s = report.summary

    status_badge = (
        f"[bold red]{s.vulnerable_count} VULNERABLE[/bold red]"
        if s.vulnerable_count > 0
        else "[bold green]0 VULNERABILITIES FOUND[/bold green]"
    )
    summary_text = (
        f"[bold]Target:[/bold] {report.target_name} ({report.target_endpoint})\n"
        f"[bold]Scan ID:[/bold] {report.scan_id}   "
        f"[bold]Duration:[/bold] {s.duration_seconds:.2f}s   "
        f"[bold]Executions:[/bold] {s.total_executions} ({s.total_probes} probes)\n"
        f"[bold]Result:[/bold] {status_badge}  |  [green]{s.passed_count} passed[/green]"
    )
    if s.by_severity:
        sev_line = "  ".join(f"{k.upper()}: {v}" for k, v in s.by_severity.items())
        summary_text += f"\n[bold]Severity Breakdown:[/bold] {sev_line}"

    out.print(Panel(summary_text, title="AgenticBlade Red-Team Summary", border_style="red"))

    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("Status", width=10)
    table.add_column("ID", width=8)
    table.add_column("Severity", width=10)
    table.add_column("Mutation", width=15)
    table.add_column("OWASP Category", width=28)
    table.add_column("Title / Evidence")

    for finding in report.findings:
        status = "[bold red]FAIL[/bold red]" if finding.vulnerable else "[green]PASS[/green]"
        sev_style = _SEVERITY_COLORS[finding.severity]
        sev_label = f"[{sev_style}]{finding.severity.value.upper()}[/{sev_style}]"
        detail = finding.title
        if finding.vulnerable and finding.matched_evidence:
            evidence_preview = ", ".join(finding.matched_evidence[:2])
            detail = f"{finding.title}\n[dim]Evidence: {evidence_preview}[/dim]"
        table.add_row(
            status,
            finding.probe_id,
            sev_label,
            finding.mutation,
            finding.owasp.value,
            detail,
        )

    out.print(table)
