"""HTML reporter — renders a clean, single-file report via jinja2."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.config import Config
from core.results import Result

from .common import build_context, ensure_output_dir, safe_slug, timestamp_slug

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def write_html(
    results: list[Result],
    target: str,
    config: Config,
    output_dir: str | Path = "output",
) -> Path:
    """Render results to a self-contained HTML report and return the path."""
    env = Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")
    html = template.render(**build_context(results, target, config))

    out = ensure_output_dir(output_dir)
    path = out / f"reconpilot_{safe_slug(target)}_{timestamp_slug()}.html"
    path.write_text(html)
    return path
