"""Certificate Transparency subdomain enumeration via crt.sh.

Passive: queries the public crt.sh CT log database, never the target itself.
"""

from __future__ import annotations

import httpx

from core.config import Config
from core.results import Result

CRTSH_URL = "https://crt.sh/"
# crt.sh is notoriously slow; give it a generous timeout independent of scans.
CRTSH_TIMEOUT = 30.0


def extract_names(entries: list[dict], target: str) -> list[str]:
    """Extract deduped, sorted hostnames under ``target`` from crt.sh entries.

    Strips wildcards, lowercases, and keeps only names within the target
    domain. Pure function (no network) so it's unit-testable.
    """
    target = target.lower()
    names: set[str] = set()
    for entry in entries:
        raw = entry.get("name_value", "")
        for name in raw.splitlines():
            name = name.strip().lstrip("*.").lower().rstrip(".")
            if name and (name == target or name.endswith("." + target)):
                names.add(name)
    return sorted(names)


async def run(target: str, config: Config) -> list[Result]:
    """Return deduped subdomains for ``target`` from Certificate Transparency.

    Network errors degrade to an empty list rather than crashing — a missing
    CT record is a normal outcome, not a failure.
    """
    params = {"q": f"%.{target}", "output": "json"}
    try:
        async with httpx.AsyncClient(timeout=CRTSH_TIMEOUT) as client:
            resp = await client.get(CRTSH_URL, params=params)
            resp.raise_for_status()
            entries = resp.json()
    except (httpx.HTTPError, ValueError):
        return []

    return [
        Result(module="crtsh", target=target, type="subdomain", value=name)
        for name in extract_names(entries, target)
    ]
