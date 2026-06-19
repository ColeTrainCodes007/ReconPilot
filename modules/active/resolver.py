"""Forward and reverse DNS resolution for an active target.

Active: resolves the target to IP(s) and PTRs them back. Scope is enforced by
the caller before this runs.
"""

from __future__ import annotations

import asyncio
import socket

import dns.exception
import dns.resolver
import dns.reversename

from core.config import Config
from core.results import Result


def _resolve_sync(target: str, config: Config) -> list[Result]:
    """Forward-resolve ``target`` to IPs, then reverse-resolve each IP."""
    results: list[Result] = []

    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror:
        return results

    ips = sorted({info[4][0] for info in infos})
    resolver = dns.resolver.Resolver()
    resolver.timeout = config.timeout
    resolver.lifetime = config.timeout

    for ip in ips:
        ptr = ""
        try:
            rev = dns.reversename.from_address(ip)
            answers = resolver.resolve(rev, "PTR")
            ptr = str(answers[0]).rstrip(".")
        except (dns.exception.DNSException, ValueError):
            ptr = ""
        results.append(
            Result(
                module="resolver",
                target=target,
                type="resolution",
                value=ip,
                metadata={"hostname": target, "ptr": ptr},
            )
        )
    return results


async def run(target: str, config: Config) -> list[Result]:
    """Resolve ``target`` forward to IPs and reverse each IP to a PTR record."""
    return await asyncio.to_thread(_resolve_sync, target, config)
