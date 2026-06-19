"""Terminal rendering of normalized results via rich tables.

Separate from the Phase 3 file reporters — this is the live CLI view.
"""

from __future__ import annotations

from collections import defaultdict

from rich.console import Console
from rich.table import Table

from .results import Result

# Friendly section titles keyed by producing module.
_MODULE_TITLES = {
    "crtsh": "Subdomains (crt.sh)",
    "shodan": "Subdomains (Shodan)",
    "dns_recon": "DNS Records",
    "whois": "WHOIS",
    "resolver": "Resolved Hosts",
    "portscan": "Open Ports",
    "banner": "Service Banners",
    "httptech": "HTTP Technology",
}


def render_results(results: list[Result], console: Console) -> None:
    """Print results grouped into one rich table per producing module."""
    if not results:
        console.print("[yellow]No results.[/yellow]")
        return

    by_module: dict[str, list[Result]] = defaultdict(list)
    for result in results:
        by_module[result.module].append(result)

    for module, items in by_module.items():
        title = _MODULE_TITLES.get(module, module)
        table = Table(title=f"{title}  ({len(items)})", title_justify="left")
        table.add_column("Type", style="cyan", no_wrap=True)
        table.add_column("Value", style="white")
        table.add_column("Detail", style="dim")

        for item in sorted(items, key=lambda r: (r.type, r.value)):
            detail = ", ".join(f"{k}={v}" for k, v in item.metadata.items())
            label = item.metadata.get("record_type") or item.metadata.get(
                "field"
            ) or item.type
            table.add_row(str(label), item.value, detail)

        console.print(table)
        console.print()
