"""Banner grabbing for service fingerprinting.

Active: connects to each open port (from the prior port scan) and reads what
the service announces. For quiet protocols it sends a minimal probe. Missing
banners are normal — many services say nothing on connect.
"""

from __future__ import annotations

import asyncio

from core.config import Config
from core.results import Result

READ_BYTES = 256
# Ports that won't talk until spoken to — send a tiny probe to elicit a banner.
HTTP_PROBE_PORTS = {80, 8080, 8000, 8888, 8008, 81, 8081, 3000, 5000}


def _clean(raw: bytes) -> str:
    """Decode a banner and collapse whitespace/control noise into one line."""
    text = raw.decode("latin-1", errors="replace")
    text = "".join(ch if ch.isprintable() or ch == " " else " " for ch in text)
    return " ".join(text.split()).strip()


async def _grab(target: str, port: int, config: Config) -> Result | None:
    """Connect to ``port`` and return a banner Result, or None if silent."""
    try:
        fut = asyncio.open_connection(target, port)
        reader, writer = await asyncio.wait_for(fut, timeout=config.timeout)
    except (OSError, asyncio.TimeoutError):
        return None

    try:
        if port in HTTP_PROBE_PORTS:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
        raw = await asyncio.wait_for(reader.read(READ_BYTES), timeout=config.timeout)
    except (OSError, asyncio.TimeoutError):
        raw = b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    banner = _clean(raw)
    if not banner:
        return None
    return Result(
        module="banner",
        target=target,
        type="banner",
        value=banner,
        metadata={"port": port},
    )


async def run(target: str, config: Config) -> list[Result]:
    """Grab banners from every open port discovered by the port scan."""
    if not config.open_ports:
        return []
    sem = asyncio.Semaphore(config.concurrency)

    async def _bounded(port: int) -> Result | None:
        async with sem:
            return await _grab(target, port, config)

    grabbed = await asyncio.gather(*(_bounded(p) for p in config.open_ports))
    return [r for r in grabbed if r is not None]
