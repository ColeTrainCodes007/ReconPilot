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

    names: set[str] = set()
    for entry in entries:
        raw = entry.get("name_value", "")
        for name in raw.splitlines():
            name = name.strip().lstrip("*.").lower().rstrip(".")
            if name and name.endswith(target.lower()):
                names.add(name)

    return [
        Result(module="crtsh", target=target, type="subdomain", value=name)
        for name in sorted(names)
    ]
