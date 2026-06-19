"""JSON reporter — dumps the full normalized result set to timestamped JSON."""

from __future__ import annotations

import json
from pathlib import Path

from core.config import Config
from core.results import Result

from .common import build_context, ensure_output_dir, safe_slug, timestamp_slug


def write_json(
    results: list[Result],
    target: str,
    config: Config,
    output_dir: str | Path = "output",
) -> Path:
    """Write results to ``output_dir`` as timestamped JSON and return the path."""
    context = build_context(results, target, config)
    context["results"] = [r.to_dict() for r in results]

    out = ensure_output_dir(output_dir)
    path = out / f"reconpilot_{safe_slug(target)}_{timestamp_slug()}.json"
    path.write_text(json.dumps(context, indent=2, default=str))
    return path
