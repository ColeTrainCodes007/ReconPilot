"""HTTP(S) technology fingerprinting from response headers.

Active: makes real HTTP requests to the target's web ports and reports the
server software, backend hints, and obvious framework fingerprints.
"""

from __future__ import annotations

import asyncio

import httpx

from core.config import Config
from core.results import Result

# Map open ports to the scheme to try. Falls back to 80/443 if the scan list
# is empty (e.g. httptech run on its own).
_PORT_SCHEMES = {80: "http", 8080: "http", 8000: "http", 8888: "http",
                 443: "https", 8443: "https"}
_DEFAULT_PORTS = {80: "http", 443: "https"}

# Response headers worth surfacing directly as tech signals.
_TECH_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version",
                 "X-AspNetMvc-Version", "X-Generator", "Via", "X-Runtime")

# Lightweight fingerprints: header substring (lowercased) -> technology name.
_FINGERPRINTS = {
    "cloudflare": "Cloudflare",
    "nginx": "nginx",
    "apache": "Apache",
    "express": "Express",
    "php": "PHP",
    "wordpress": "WordPress",
    "drupal": "Drupal",
    "laravel": "Laravel",
    "django": "Django",
    "asp.net": "ASP.NET",
}


def _target_ports(config: Config) -> dict[int, str]:
    """Web ports to probe, from open scan results or sensible defaults."""
    if config.open_ports:
        web = {p: s for p, s in _PORT_SCHEMES.items() if p in config.open_ports}
        if web:
            return web
    return dict(_DEFAULT_PORTS)


async def _probe(target: str, port: int, scheme: str, config: Config) -> list[Result]:
    """Fetch one web endpoint and extract tech signals from its headers."""
    url = f"{scheme}://{target}:{port}/"
    try:
        # verify=False is intentional: recon targets routinely present
        # self-signed/expired certs and we must still fingerprint them. No
        # secrets are sent — this is an unauthenticated GET for headers only.
        async with httpx.AsyncClient(
            timeout=config.timeout, verify=False, follow_redirects=True
        ) as client:
            resp = await client.get(url)
    except httpx.HTTPError:
        return []

    results: list[Result] = []
    headers = resp.headers
    for name in _TECH_HEADERS:
        if name in headers:
            results.append(
                Result(
                    module="httptech",
                    target=target,
                    type="http_header",
                    value=f"{name}: {headers[name]}",
                    metadata={"port": port, "status": resp.status_code},
                )
            )

    haystack = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    for needle, tech in _FINGERPRINTS.items():
        if needle in haystack:
            results.append(
                Result(
                    module="httptech",
                    target=target,
                    type="technology",
                    value=tech,
                    metadata={"port": port},
                )
            )
    return results


async def run(target: str, config: Config) -> list[Result]:
    """Probe the target's web ports and report server/framework tech."""
    ports = _target_ports(config)
    batches = await asyncio.gather(
        *(_probe(target, port, scheme, config) for port, scheme in ports.items())
    )
    # Dedupe technology hits that show up on multiple ports/headers.
    seen: set[tuple[str, str]] = set()
    results: list[Result] = []
    for batch in batches:
        for r in batch:
            key = (r.type, r.value)
            if r.type == "technology" and key in seen:
                continue
            seen.add(key)
            results.append(r)
    return results
