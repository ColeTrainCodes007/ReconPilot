"""WHOIS registration lookups (registrar, dates, name servers).

Passive: queries the registrar/WHOIS infrastructure, not the target host.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

import whois as whois_lib

from core.config import Config
from core.results import Result

# Fields we surface, mapped to the type label used on the Result.
_FIELDS = {
    "registrar": "registrar",
    "creation_date": "created",
    "expiration_date": "expires",
}


def _first(value: Any) -> Any:
    """WHOIS libs return dates/strings or lists of them — take the first."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _stringify(value: Any) -> str:
    """Render a WHOIS field into a clean display string."""
    if isinstance(value, datetime):
        return value.date().isoformat()
    return str(value).strip()


def _query_sync(target: str, config: Config) -> list[Result]:
    """Blocking WHOIS lookup; degrades to empty on any lookup failure."""
    try:
        record = whois_lib.whois(target)
    except Exception:  # noqa: BLE001 - whois libs raise many undocumented types
        return []

    if record is None:
        return []

    results: list[Result] = []
    for field, label in _FIELDS.items():
        value = _first(record.get(field))
        if value:
            results.append(
                Result(
                    module="whois",
                    target=target,
                    type="whois",
                    value=_stringify(value),
                    metadata={"field": label},
                )
            )

    name_servers = record.get("name_servers") or []
    if isinstance(name_servers, str):
        name_servers = [name_servers]
    for ns in sorted({ns.lower().rstrip(".") for ns in name_servers if ns}):
        results.append(
            Result(
                module="whois",
                target=target,
                type="whois",
                value=ns,
                metadata={"field": "name_server"},
            )
        )

    return results


async def run(target: str, config: Config) -> list[Result]:
    """Return registrar, creation/expiry dates, and name servers for ``target``."""
    return await asyncio.to_thread(_query_sync, target, config)
