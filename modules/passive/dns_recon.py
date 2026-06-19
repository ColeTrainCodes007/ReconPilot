"""DNS record enumeration (A, AAAA, MX, TXT, NS).

Technically these queries hit a resolver, not the target host, so they're
treated as passive OSINT alongside crt.sh and whois.
"""

from __future__ import annotations

import asyncio

import dns.exception
import dns.resolver

from core.config import Config
from core.results import Result

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS")


def _record_value(record_type: str, rdata: dns.resolver.Answer) -> str:
    """Render a single rdata into a clean string per record type."""
    if record_type == "MX":
        return f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}"
    if record_type == "TXT":
        return "".join(part.decode() for part in rdata.strings)
    return rdata.to_text().rstrip(".")


def _query_sync(target: str, config: Config) -> list[Result]:
    """Blocking DNS lookups across all record types."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = config.timeout
    resolver.lifetime = config.timeout

    results: list[Result] = []
    for record_type in RECORD_TYPES:
        try:
            answers = resolver.resolve(target, record_type)
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            continue  # missing record type / no answer is normal, not an error

        for rdata in answers:
            results.append(
                Result(
                    module="dns_recon",
                    target=target,
                    type="dns_record",
                    value=_record_value(record_type, rdata),
                    metadata={"record_type": record_type},
                )
            )
    return results


async def run(target: str, config: Config) -> list[Result]:
    """Return A/AAAA/MX/TXT/NS records for ``target``, skipping missing types."""
    return await asyncio.to_thread(_query_sync, target, config)
