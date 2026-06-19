#!/usr/bin/env python3
"""Generate docs/demo.{svg,png} — a terminal screenshot of a real ReconPilot run.

Runs an actual active scan and exports the rich output to SVG, then renders a
PNG via macOS Quick Look (qlmanage). The README uses the PNG because GitHub
strips the embedded CSS from rich SVGs. The SVG is kept as the source artifact.

Usage:
    python scripts/make_demo.py [target] [scope.yaml]
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import sys
from pathlib import Path

# Make the project root importable when run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rich.console import Console

from core import orchestrator
from core.config import load_config
from core.display import render_results


def main() -> None:
    target = sys.argv[1] if len(sys.argv) > 1 else "scanme.nmap.org"
    scope_file = sys.argv[2] if len(sys.argv) > 2 else "scope.yaml"

    config = load_config(scope_file)
    config.scope.enforce(target)

    console = Console(record=True, width=100)
    console.print(f"[bold green]$ reconpilot active {target}[/bold green]\n")
    results = asyncio.run(orchestrator.run_active(target, config))
    render_results(results, console)

    docs = Path(__file__).resolve().parent.parent / "docs"
    docs.mkdir(exist_ok=True)
    svg = docs / "demo.svg"
    console.save_svg(str(svg), title=f"ReconPilot — active {target}")
    print(f"wrote {svg}  ({len(results)} findings)")

    # Render PNG via macOS Quick Look (WebKit renders the rich SVG's CSS).
    if shutil.which("qlmanage"):
        subprocess.run(
            ["qlmanage", "-t", "-s", "1238", "-o", str(docs), str(svg)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        thumb = docs / "demo.svg.png"
        if thumb.exists():
            thumb.replace(docs / "demo.png")
            print(f"wrote {docs / 'demo.png'}")
    else:
        print("qlmanage not found — PNG not generated (macOS only).")


if __name__ == "__main__":
    main()
