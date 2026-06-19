"""ReconPilot — authorization-first reconnaissance CLI.

Entry point. Wires the Typer CLI to the core config/scope layer and (in later
phases) the passive, active, and reporting modules.
"""

from __future__ import annotations

import typer
from rich.console import Console
from rich.panel import Panel

from core.config import Config, ConfigError, load_config
from core.scope import ScopeError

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


@app.command()
def passive(
    target: str = typer.Argument(..., help="Domain to gather OSINT on."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
) -> None:
    """Run passive OSINT (no packets to the target). [Phase 1]"""
    config = _load(scope_file)
    in_scope = config.scope.is_in_scope(target)
    console.print(
        f"[cyan]Passive recon[/cyan] queued for [bold]{target}[/bold] "
        f"(in scope: {in_scope}). Passive modules land in Phase 1."
    )


@app.command()
def active(
    target: str = typer.Argument(..., help="In-scope host/IP to scan."),
    scope_file: str = typer.Option("scope.yaml", "--scope", help="Scope file."),
) -> None:
    """Run active recon (touches the target). Scope-enforced. [Phase 2]"""
    config = _load(scope_file)
    _enforce(config, target)
    console.print(
        f"[green]In scope.[/green] Active recon for [bold]{target}[/bold] "
        "lands in Phase 2."
    )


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
