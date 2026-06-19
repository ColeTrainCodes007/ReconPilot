"""ReconPilot — authorization-first reconnaissance CLI.

Entry point. Wires the Typer CLI to the core config/scope/orchestration layer
and the passive, active, and reporting modules.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Callable

import typer
from rich.console import Console
from rich.panel import Panel

from core import orchestrator
from core.config import Config, ConfigError, load_config
from core.display import render_results
from core.results import Result
from core.scope import ScopeError
from modules.active import portscan
from modules.report import html_out, json_out

VALID_FORMATS = {"json", "html"}

DISCLAIMER = (
    "AUTHORIZATION REQUIRED: Only run ReconPilot against assets you own or "
    "have explicit written permission to test. Active modules validate every "
    "target against scope.yaml and refuse anything not explicitly authorized. "
    "Unauthorized scanning may be illegal."
)

app = typer.Typer(
    name="reconpilot",
    help=f"Authorization-first pentest reconnaissance toolkit.\n\n{DISCLAIMER}",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def _load(scope_file: str) -> Config:
    """Load config, printing a clean error and exiting on failure."""
    try:
        return load_config(scope_file)
    except ConfigError as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2)


def _enforce(config: Config, target: str) -> None:
    """Enforce scope for an active target, exiting cleanly on a miss."""
    try:
        config.scope.enforce(target)
    except ScopeError as exc:
        console.print(
            Panel(
                str(exc),
                title="[bold red]OUT OF SCOPE — ABORTING[/bold red]",
                border_style="red",
            )
        )
        raise typer.Exit(code=3)


def _make_warn(quiet: bool) -> Callable[[str], None]:
    """Build a warning sink that respects --quiet."""

    def warn(msg: str) -> None:
        if not quiet:
            console.print(f"[yellow]Warning:[/yellow] {msg}")

    return warn


def _status(label: str, quiet: bool):
    """Return a rich status spinner, or a no-op context when quiet."""
    if quiet:
        return contextlib.nullcontext()
    return console.status(f"[cyan]{label}[/cyan]")


def _parse_formats(fmt: str) -> list[str]:
    """Parse a --format list like 'json,html', exiting on an unknown format."""
    formats = [f.strip().lower() for f in fmt.split(",") if f.strip()]
    unknown = set(formats) - VALID_FORMATS
    if unknown:
        console.print(
            f"[bold red]Invalid --format:[/bold red] {', '.join(sorted(unknown))}. "
            f"Choose from: {', '.join(sorted(VALID_FORMATS))}."
        )
        raise typer.Exit(code=2)
    return formats or ["json", "html"]


def _emit_reports(
    results: list[Result],
    target: str,
    config: Config,
    output_dir: str,
    formats: list[str],
) -> None:
    """Write the requested report formats and print their paths."""
    if "json" in formats:
        path = json_out.write_json(results, target, config, output_dir)
        console.print(f"[green]JSON report:[/green] {path}")
    if "html" in formats:
        path = html_out.write_html(results, target, config, output_dir)
        console.print(f"[green]HTML report:[/green] {path}")


def _apply_scan_flags(
    config: Config, ports: str | None, top: int | None,
    timeout: float, concurrency: int,
) -> None:
    """Translate active-scan CLI flags onto the config, exiting on bad input."""
    config.timeout = timeout
    config.concurrency = concurrency
    if ports is not None:
        try:
            config.ports = portscan.parse_ports(ports)
        except ValueError as exc:
            console.print(f"[bold red]Invalid --ports:[/bold red] {exc}")
            raise typer.Exit(code=2)
    elif top is not None:
        config.ports = sorted(portscan.TOP_PORTS[:top])


def _finish(
    results: list[Result], target: str, config: Config, *,
    quiet: bool, verbose: bool, report: bool, formats: list[str], output_dir: str,
) -> None:
    """Render, optionally report, and print a verbose summary."""
    if not quiet:
        render_results(results, console)
    if verbose:
        console.print(f"[dim]{len(results)} findings for {target}.[/dim]")
    if report:
        _emit_reports(results, target, config, output_dir, formats)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
@app.command()
def passive(
    target: str = typer.Argument(..., help="Domain to gather OSINT on."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
    report: bool = typer.Option(False, "--report", help="Write reports."),
    fmt: str = typer.Option("json,html", "--format", help="Report formats."),
    output_dir: str = typer.Option("output", "--output-dir", help="Report directory."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress tables."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Extra detail."),
) -> None:
    """Run passive OSINT (no packets to the target)."""
    config = _load(scope_file)
    formats = _parse_formats(fmt)
    in_scope = config.scope.is_in_scope(target)
    # Passive modules don't touch the target, so scope isn't enforced — but we
    # log what was queried, per the authorization-first design.
    if not quiet:
        console.print(
            f"[cyan]Passive recon[/cyan] on [bold]{target}[/bold] "
            f"(in declared scope: {in_scope})\n"
        )
    warn = _make_warn(quiet)
    with _status("Querying crt.sh, DNS, WHOIS…", quiet):
        results = asyncio.run(orchestrator.run_passive(target, config, warn))
    _finish(results, target, config, quiet=quiet, verbose=verbose,
            report=report, formats=formats, output_dir=output_dir)


@app.command()
def active(
    target: str = typer.Argument(..., help="In-scope host/IP to scan."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
    ports: str | None = typer.Option(
        None, "--ports", help="Ports to scan, e.g. '22,80,443' or '1-1024'."
    ),
    top: int | None = typer.Option(None, "--top", help="Scan the top N ports."),
    timeout: float = typer.Option(3.0, "--timeout", help="Per-connection timeout (s)."),
    concurrency: int = typer.Option(100, "--concurrency", help="Max concurrent connects."),
    report: bool = typer.Option(False, "--report", help="Write reports."),
    fmt: str = typer.Option("json,html", "--format", help="Report formats."),
    output_dir: str = typer.Option("output", "--output-dir", help="Report directory."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress tables."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Extra detail."),
) -> None:
    """Run active recon (touches the target). Scope-enforced."""
    config = _load(scope_file)
    _enforce(config, target)
    _apply_scan_flags(config, ports, top, timeout, concurrency)
    formats = _parse_formats(fmt)

    if not quiet:
        console.print(f"[green]In scope.[/green] Active recon on [bold]{target}[/bold]\n")
    warn = _make_warn(quiet)
    with _status("Resolving, scanning ports, grabbing banners…", quiet):
        results = asyncio.run(orchestrator.run_active(target, config, warn))
    _finish(results, target, config, quiet=quiet, verbose=verbose,
            report=report, formats=formats, output_dir=output_dir)


@app.command()
def full(
    target: str = typer.Argument(..., help="In-scope target for a full run."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
    ports: str | None = typer.Option(
        None, "--ports", help="Ports to scan, e.g. '22,80,443' or '1-1024'."
    ),
    top: int | None = typer.Option(None, "--top", help="Scan the top N ports."),
    timeout: float = typer.Option(3.0, "--timeout", help="Per-connection timeout (s)."),
    concurrency: int = typer.Option(100, "--concurrency", help="Max concurrent connects."),
    max_hosts: int = typer.Option(5, "--max-hosts", help="Max hosts scanned at once."),
    report: bool = typer.Option(True, "--report/--no-report", help="Write reports."),
    fmt: str = typer.Option("json,html", "--format", help="Report formats."),
    output_dir: str = typer.Option("output", "--output-dir", help="Report directory."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress tables."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Extra detail."),
) -> None:
    """Chain passive -> active (incl. discovered subdomains) -> report."""
    config = _load(scope_file)
    _enforce(config, target)
    _apply_scan_flags(config, ports, top, timeout, concurrency)
    formats = _parse_formats(fmt)

    if not quiet:
        console.print(
            f"[green]In scope.[/green] Full recon pipeline on [bold]{target}[/bold]\n"
        )
    warn = _make_warn(quiet)
    with _status("Passive OSINT, then scanning target + subdomains…", quiet):
        results = asyncio.run(
            orchestrator.run_full(target, config, warn, max_hosts=max_hosts)
        )
    _finish(results, target, config, quiet=quiet, verbose=verbose,
            report=report, formats=formats, output_dir=output_dir)


if __name__ == "__main__":
    app()
