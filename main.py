"""ReconPilot — authorization-first reconnaissance CLI.

Entry point. Wires the Typer CLI to the core config/scope layer and (in later
phases) the passive, active, and reporting modules.
"""

from __future__ import annotations

import asyncio

import typer
from rich.console import Console
from rich.panel import Panel

from core.config import Config, ConfigError, load_config
from core.display import render_results
from core.results import Result
from core.scope import ScopeError
from modules.active import banner, httptech, portscan, resolver
from modules.passive import crtsh, dns_recon, shodan, whois
from modules.report import html_out, json_out

PASSIVE_MODULES = (crtsh, dns_recon, whois, shodan)
# Order matters: resolver + portscan run first; portscan populates
# config.open_ports, which banner and httptech then consume.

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


def _load(scope_file: str) -> Config:
    """Load config, printing a clean error and exiting on failure."""
    try:
        return load_config(scope_file)
    except ConfigError as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2)


def _emit_reports(
    results: list[Result], target: str, config: Config, output_dir: str
) -> None:
    """Write JSON + HTML reports and print their paths."""
    json_path = json_out.write_json(results, target, config, output_dir)
    html_path = html_out.write_html(results, target, config, output_dir)
    console.print(f"[green]JSON report:[/green] {json_path}")
    console.print(f"[green]HTML report:[/green] {html_path}")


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


async def _run_passive(target: str, config: Config) -> list[Result]:
    """Run every passive module concurrently and flatten their results."""
    tasks = [module.run(target, config) for module in PASSIVE_MODULES]
    module_results = await asyncio.gather(*tasks, return_exceptions=True)

    results: list[Result] = []
    for module, outcome in zip(PASSIVE_MODULES, module_results):
        if isinstance(outcome, Exception):
            console.print(
                f"[yellow]Warning:[/yellow] {module.__name__} failed: {outcome}"
            )
            continue
        results.extend(outcome)
    return results


@app.command()
def passive(
    target: str = typer.Argument(..., help="Domain to gather OSINT on."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
    report: bool = typer.Option(False, "--report", help="Write JSON + HTML reports."),
    output_dir: str = typer.Option("output", "--output-dir", help="Report directory."),
) -> None:
    """Run passive OSINT (no packets to the target). [Phase 1]"""
    config = _load(scope_file)
    in_scope = config.scope.is_in_scope(target)
    # Passive modules don't touch the target, so scope isn't enforced — but we
    # log what was queried, per the authorization-first design.
    console.print(
        f"[cyan]Passive recon[/cyan] on [bold]{target}[/bold] "
        f"(in declared scope: {in_scope})\n"
    )
    with console.status("[cyan]Querying crt.sh, DNS, WHOIS…[/cyan]"):
        results = asyncio.run(_run_passive(target, config))
    render_results(results, console)
    if report:
        _emit_reports(results, target, config, output_dir)


async def _gather(modules, target: str, config: Config) -> list[Result]:
    """Run a set of modules concurrently, warning (not crashing) on failures."""
    outcomes = await asyncio.gather(
        *(m.run(target, config) for m in modules), return_exceptions=True
    )
    results: list[Result] = []
    for module, outcome in zip(modules, outcomes):
        if isinstance(outcome, Exception):
            console.print(
                f"[yellow]Warning:[/yellow] {module.__name__} failed: {outcome}"
            )
            continue
        results.extend(outcome)
    return results


async def _run_active(target: str, config: Config) -> list[Result]:
    """Resolve + scan, then banner/fingerprint the discovered open ports."""
    results = await _gather((resolver, portscan), target, config)
    # banner + httptech depend on config.open_ports set by the port scan.
    results += await _gather((banner, httptech), target, config)
    return results


def _apply_scan_flags(config: Config, ports: str | None, top: int | None,
                      timeout: float, concurrency: int) -> None:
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


@app.command()
def active(
    target: str = typer.Argument(..., help="In-scope host/IP to scan."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
    ports: str | None = typer.Option(
        None, "--ports", help="Ports to scan, e.g. '22,80,443' or '1-1024'."
    ),
    top: int | None = typer.Option(
        None, "--top", help="Scan the top N most common ports."
    ),
    timeout: float = typer.Option(3.0, "--timeout", help="Per-connection timeout (s)."),
    concurrency: int = typer.Option(100, "--concurrency", help="Max concurrent connects."),
    report: bool = typer.Option(False, "--report", help="Write JSON + HTML reports."),
    output_dir: str = typer.Option("output", "--output-dir", help="Report directory."),
) -> None:
    """Run active recon (touches the target). Scope-enforced. [Phase 2]"""
    config = _load(scope_file)
    _enforce(config, target)
    _apply_scan_flags(config, ports, top, timeout, concurrency)

    console.print(
        f"[green]In scope.[/green] Active recon on [bold]{target}[/bold]\n"
    )
    with console.status("[cyan]Resolving, scanning ports, grabbing banners…[/cyan]"):
        results = asyncio.run(_run_active(target, config))
    render_results(results, console)
    if report:
        _emit_reports(results, target, config, output_dir)


@app.command()
def full(
    target: str = typer.Argument(..., help="In-scope target for a full run."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
) -> None:
    """Chain passive -> active -> report. Scope-enforced. [Phase 4]"""
    config = _load(scope_file)
    _enforce(config, target)
    console.print(
        f"[green]In scope.[/green] Full pipeline for [bold]{target}[/bold] "
        "lands in Phase 4."
    )


if __name__ == "__main__":
    app()
