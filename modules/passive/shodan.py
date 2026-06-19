"""Optional Shodan enrichment — only runs when a Shodan API key is present.

Uses Shodan's DNS domain endpoint over plain HTTP (no SDK dependency). Passive:
all data comes from Shodan's index, not the target. Set ``SHODAN_API_KEY`` in
the environment to enable.
"""

from __future__ import annotations

import httpx

from core.config import Config
from core.results import Result

SHODAN_DOMAIN_URL = "https://api.shodan.io/dns/domain/{domain}"


async def run(target: str, config: Config) -> list[Result]:
    """Return Shodan-known subdomains for ``target``.

    No-op (empty list) when no API key is configured, so the module can sit in
    the pipeline unconditionally.
    """
    if not config.has_shodan:
        return []

    url = SHODAN_DOMAIN_URL.format(domain=target)
    try:
        async with httpx.AsyncClient(timeout=config.timeout * 3) as client:
            resp = await client.get(url, params={"key": config.shodan_api_key})
            resp.raise_for_status()
            data = resp.json()
    except (httpx.HTTPError, ValueError):
        return []

    results: list[Result] = []
    for sub in data.get("subdomains", []):
        fqdn = f"{sub}.{target}".lower()
        results.append(
            Result(
                module="shodan",
                target=target,
                type="subdomain",
                value=fqdn,
                metadata={"source": "shodan"},
            )
        )
    return results
