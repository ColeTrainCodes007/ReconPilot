"""Async TCP connect port scanner.

Active: opens real TCP connections to the target. Uses raw asyncio sockets so
there's no nmap dependency. Concurrency is capped by a semaphore and every
connection has a timeout, so closed/filtered ports are normal, not errors.

The scanner also records its open ports onto ``config.open_ports`` so the
banner and HTTP-tech modules know where to look.
"""

from __future__ import annotations

import asyncio

from core.config import Config
from core.results import Result

# Common TCP ports, ordered roughly by real-world frequency so ``--top N``
# takes the most useful N. This is the default scan set.
TOP_PORTS: tuple[int, ...] = (
    80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723,
    111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
    10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433, 49152,
    2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081,
    2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427,
    49156, 543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070,
    5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028, 873,
    1755, 2717, 4899, 9100, 119, 37,
)

DEFAULT_PORT_COUNT = 100


def parse_ports(spec: str) -> list[int]:
    """Parse a ``--ports`` spec like ``"22,80,443"`` or ``"1-1024"``.

    Raises:
        ValueError: on a malformed spec or out-of-range port.
    """
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))
    if any(p < 1 or p > 65535 for p in ports):
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def _select_ports(config: Config) -> list[int]:
    """Pick the port set to scan: explicit list, else the default top set."""
    if config.ports:
        return sorted(set(config.ports))
    return sorted(TOP_PORTS[:DEFAULT_PORT_COUNT])


async def _scan_one(
    ip: str, port: int, config: Config, sem: asyncio.Semaphore
) -> int | None:
    """Return ``port`` if a TCP connect succeeds, else ``None``."""
    async with sem:
        try:
            fut = asyncio.open_connection(ip, port)
            _, writer = await asyncio.wait_for(fut, timeout=config.timeout)
        except (OSError, asyncio.TimeoutError):
            return None
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return port


async def run(target: str, config: Config) -> list[Result]:
    """Scan ``target`` and return one Result per open TCP port.

    ``target`` may be a hostname or IP; it is resolved once up front.
    """
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(target, None)
        ip = infos[0][4][0]
    except (OSError, IndexError):
        return []

    ports = _select_ports(config)
    sem = asyncio.Semaphore(config.concurrency)
    scanned = await asyncio.gather(*(_scan_one(ip, p, config, sem) for p in ports))

    open_ports = sorted(p for p in scanned if p is not None)
    config.open_ports = open_ports  # hand off to banner/httptech

    return [
        Result(
            module="portscan",
            target=target,
            type="port",
            value=str(port),
            metadata={"state": "open", "ip": ip},
        )
        for port in open_ports
    ]
