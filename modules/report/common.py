"""Shared helpers for the JSON and HTML reporters.

Reporters consume the normalized result set rather than producing it, so they
don't follow the ``run(target, config)`` module interface. They share a single
report context so JSON and HTML always describe the same findings.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.config import Config
from core.results import Result

# Human-friendly section titles keyed by producing module (report ordering).
SECTION_TITLES = (
    ("crtsh", "Subdomains — Certificate Transparency"),
    ("shodan", "Subdomains — Shodan"),
    ("dns_recon", "DNS Records"),
    ("whois", "WHOIS"),
    ("resolver", "Resolved Hosts"),
    ("portscan", "Open Ports"),
    ("banner", "Service Banners"),
    ("httptech", "HTTP Technology"),
)


def safe_slug(target: str) -> str:
    """Make a filesystem-safe slug from a target host/IP."""
    slug = re.sub(r"[^A-Za-z0-9._-]", "_", target).strip("._-")
    return slug or "target"


def timestamp_slug(when: datetime | None = None) -> str:
    """Return a compact ``YYYYMMDD-HHMMSS`` UTC stamp for filenames."""
    when = when or datetime.now(timezone.utc)
    return when.strftime("%Y%m%d-%H%M%S")


def build_context(
    results: list[Result], target: str, config: Config
) -> dict[str, Any]:
    """Assemble the data both reporters render from.

    Returns a dict with the engagement header, per-module sections (in a stable
    order), and summary counts.
    """
    by_module: dict[str, list[Result]] = defaultdict(list)
    for result in results:
        by_module[result.module].append(result)

    sections = []
    for module, title in SECTION_TITLES:
        items = by_module.get(module)
        if not items:
            continue
        sections.append(
            {
                "module": module,
                "title": title,
                "count": len(items),
                "results": sorted(items, key=lambda r: (r.type, r.value)),
            }
        )

    return {
        "tool": "ReconPilot",
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engagement": config.engagement,
        "summary": {
            "total": len(results),
            "by_module": {m: len(v) for m, v in by_module.items()},
        },
        "sections": sections,
    }


def ensure_output_dir(output_dir: str | Path) -> Path:
    """Create and return the output directory."""
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path
