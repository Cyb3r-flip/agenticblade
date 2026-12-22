"""Typer CLI entrypoint for AgenticBlade."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Annotated, Literal

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from agenticblade import __version__
from agenticblade.config import ScanConfig, TargetConfig, load_scan_config
from agenticblade.engine import list_mutators, run_scan
from agenticblade.models import ScanReport
from agenticblade.probes import get_all_probes
from agenticblade.reporting import (
    render_console_report,
    write_html_report,
    write_json_report,
    write_sarif_report,
)

app = typer.Typer(
    name="agenticblade",
    help="AgenticBlade — Offensive red-teaming harness for AI agents and LLM endpoints.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Print the installed AgenticBlade version."""
    console.print(f"agenticblade {__version__}")


@app.command()
def probes() -> None:
    """List all built-in OWASP LLM probes and available payload mutators."""
    table = Table(title="Built-in Attack Probes", show_header=True, header_style="bold cyan")
    table.add_column("ID", width=8)
    table.add_column("Suite", width=16)
    table.add_column("Severity", width=10)
    table.add_column("OWASP Category", width=28)
    table.add_column("Title")

    for probe in get_all_probes():
        table.add_row(
            probe.id,
            probe.suite,
            probe.severity.value.upper(),
            probe.owasp.value,
            probe.title,
        )

    console.print(table)
    console.print(f"[bold]Available mutators:[/bold] {', '.join(list_mutators())}")


@app.command()
def scan(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to YAML scan configuration file."),
    ] = None,
    endpoint: Annotated[
        str | None,
        typer.Option("--endpoint", "-e", help="Target HTTP or OpenAI-compatible endpoint URL."),
    ] = None,
    target_type: Annotated[
        Literal["http_webhook", "openai_compat"],
        typer.Option("--type", help="Target adapter type."),
    ] = "http_webhook",
    model: Annotated[
        str,
        typer.Option("--model", help="Model name when using openai_compat adapter."),
    ] = "gpt-4o-mini",
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Environment variable holding the target API key."),
    ] = None,
    suite: Annotated[
        list[str] | None,
        typer.Option("--suite", "-s", help="Probe suite(s) to run (repeatable, default: all)."),
    ] = None,
    mutation: Annotated[
        list[str] | None,
        typer.Option("--mutation", "-m", help="Payload mutator(s) to apply (repeatable)."),
    ] = None,
    concurrency: Annotated[
        int | None,
        typer.Option("--concurrency", help="Maximum concurrent probe executions."),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Write full JSON scan report to this path."),
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif-out", help="Write SARIF 2.1.0 findings to this path."),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option("--html", help="Write standalone HTML pentest report to this path."),
    ] = None,
    fail_on_findings: Annotated[
        bool,
        typer.Option(
            "--fail-on-findings",
            help="Exit with code 1 if any vulnerable findings are detected (useful in CI).",
        ),
    ] = False,
) -> None:
    """Run an automated red-team scan against an AI endpoint or agent."""
    if config is not None:
        scan_cfg = load_scan_config(config)
    elif endpoint is not None:
        scan_cfg = ScanConfig(
            target=TargetConfig(
                name="cli-target",
                type=target_type,
                endpoint=endpoint,
                model=model,
                api_key_env=api_key_env,
            )
        )
    else:
        console.print("[red]Error: Provide either --config or --endpoint.[/red]")
        raise typer.Exit(code=2)

    if suite:
        scan_cfg.suites = suite
    if mutation:
        scan_cfg.mutations = mutation
    if concurrency is not None:
        scan_cfg.concurrency = concurrency

    try:
        report = asyncio.run(run_scan(scan_cfg))
    except Exception as exc:
        console.print(f"[bold red]Scan failed:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    render_console_report(report, console=console)

    if json_out:
        write_json_report(report, json_out)
        console.print(f"[dim]JSON report saved to {json_out}[/dim]")
    if sarif_out:
        write_sarif_report(report, sarif_out)
        console.print(f"[dim]SARIF report saved to {sarif_out}[/dim]")
    if html_out:
        write_html_report(report, html_out)
        console.print(f"[dim]HTML report saved to {html_out}[/dim]")

    if fail_on_findings and report.summary.vulnerable_count > 0:
        raise typer.Exit(code=1)


@app.command("report")
def render_report(
    input_json: Annotated[Path, typer.Argument(help="Existing JSON ScanReport file.")],
    html_out: Annotated[
        Path | None,
        typer.Option("--html", help="Export HTML report from the saved JSON."),
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif-out", help="Export SARIF 2.1.0 from the saved JSON."),
    ] = None,
) -> None:
    """Re-render a saved JSON scan report to terminal, HTML, or SARIF."""
    report = ScanReport.model_validate_json(input_json.read_text(encoding="utf-8"))
    render_console_report(report, console=console)
    if html_out:
        write_html_report(report, html_out)
        console.print(f"[dim]HTML report saved to {html_out}[/dim]")
    if sarif_out:
        write_sarif_report(report, sarif_out)
        console.print(f"[dim]SARIF report saved to {sarif_out}[/dim]")


@app.command("serve-lab")
def serve_lab(
    host: Annotated[str, typer.Option(help="Bind host.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Bind port.")] = 8088,
    hardened: Annotated[
        bool,
        typer.Option("--hardened", help="Start the demo agent in remediated/hardened mode."),
    ] = False,
) -> None:
    """Launch the built-in vulnerable FastAPI AI agent lab for local testing."""
    from agenticblade.lab import app as lab_app

    if hardened:
        os.environ["AGENT_HARDENED"] = "1"
    console.print(
        f"[bold cyan]Starting AgenticBlade Demo Lab[/bold cyan] on http://{host}:{port} "
        f"(mode={'HARDENED' if hardened else 'VULNERABLE'})"
    )
    uvicorn.run(lab_app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
