"""Module orchestration — chains passive, active, and full pipelines.

Centralizes how modules are run so the CLI commands stay thin. Every module
keeps its uniform ``run(target, config) -> list[Result]`` contract; this layer
decides ordering, concurrency, and how discovered subdomains feed the active
phase.
"""

from __future__ import annotations

import asyncio
import dataclasses
from typing import Callable

from core.config import Config
from core.results import Result
from modules.active import banner, httptech, portscan, resolver
from modules.passive import crtsh, dns_recon, shodan, whois

PASSIVE_MODULES = (crtsh, dns_recon, whois, shodan)
# resolver + portscan run first; portscan populates config.open_ports, which
# banner and httptech then consume.
ACTIVE_DISCOVERY = (resolver, portscan)
ACTIVE_FINGERPRINT = (banner, httptech)

Warn = Callable[[str], None]


def _noop(_msg: str) -> None:
    """Default warning sink — discard."""


async def _gather(modules, target: str, config: Config, warn: Warn) -> list[Result]:
    """Run modules concurrently, reporting failures via ``warn`` not crashing."""
    outcomes = await asyncio.gather(
        *(m.run(target, config) for m in modules), return_exceptions=True
    )
    results: list[Result] = []
    for module, outcome in zip(modules, outcomes):
        if isinstance(outcome, Exception):
            warn(f"{module.__name__} failed: {outcome}")
            continue
        results.extend(outcome)
    return results


async def run_passive(target: str, config: Config, warn: Warn = _noop) -> list[Result]:
    """Run all passive OSINT modules concurrently."""
    return await _gather(PASSIVE_MODULES, target, config, warn)


async def run_active(target: str, config: Config, warn: Warn = _noop) -> list[Result]:
    """Resolve + scan, then banner/fingerprint the discovered open ports."""
    results = await _gather(ACTIVE_DISCOVERY, target, config, warn)
    results += await _gather(ACTIVE_FINGERPRINT, target, config, warn)
    return results


async def run_full(
    target: str,
    config: Config,
    warn: Warn = _noop,
    max_hosts: int = 5,
) -> list[Result]:
    """Passive recon, then active-scan the target plus discovered subdomains.

    Each host gets its own config copy so the shared ``open_ports`` hand-off
    never collides across concurrently-scanned hosts. Scope is re-checked per
    host as defense in depth — out-of-scope discoveries are skipped, not hit.
    """
    passive_results = await run_passive(target, config, warn)

    subdomains = sorted({r.value for r in passive_results if r.type == "subdomain"})
    hosts = [target] + [s for s in subdomains if s != target]

    sem = asyncio.Semaphore(max_hosts)

    async def _scan_host(host: str) -> list[Result]:
        if not config.scope.is_in_scope(host):
            warn(f"skipping out-of-scope discovery: {host}")
            return []
        async with sem:
            host_config = dataclasses.replace(config, open_ports=[])
            return await run_active(host, host_config, warn)

    batches = await asyncio.gather(*(_scan_host(h) for h in hosts))
    active_results = [r for batch in batches for r in batch]
    return passive_results + active_results
