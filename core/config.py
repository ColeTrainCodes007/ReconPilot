"""Load and validate ``scope.yaml`` and runtime settings.

The :class:`Config` object is passed to every module's ``run(target, config)``
call. It carries the parsed scope, engagement metadata, and optional secrets
(API keys) sourced from the environment — never committed to the repo.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .scope import Scope


class ConfigError(Exception):
    """Raised when scope.yaml is missing, malformed, or incomplete."""


@dataclass(slots=True)
class Config:
    """Runtime configuration shared across all modules."""

    scope: Scope
    engagement: dict[str, Any] = field(default_factory=dict)
    shodan_api_key: str | None = None

    # Scan tuning — sane defaults, overridable by CLI flags.
    timeout: float = 3.0
    concurrency: int = 100

    # Scan state shared across the chained active modules. ``ports`` is the
    # set to scan (None = module default); ``open_ports`` is populated by the
    # port scanner so banner/httptech know where to look.
    ports: list[int] | None = None
    open_ports: list[int] = field(default_factory=list)

    @property
    def has_shodan(self) -> bool:
        """True if a Shodan API key is available for the optional module."""
        return bool(self.shodan_api_key)


def load_config(scope_path: str | Path = "scope.yaml") -> Config:
    """Load and validate scope.yaml, returning a :class:`Config`.

    Args:
        scope_path: Path to the scope file.

    Raises:
        ConfigError: If the file is missing or structurally invalid.
    """
    path = Path(scope_path)
    if not path.is_file():
        raise ConfigError(
            f"Scope file not found: {path}\n"
            "ReconPilot requires a scope.yaml declaring authorized targets "
            "before it will run. See the README for the format."
        )

    try:
        data = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"scope.yaml is not valid YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("scope.yaml must be a mapping at the top level.")

    targets = data.get("authorized_targets")
    if not isinstance(targets, list) or not targets:
        raise ConfigError(
            "scope.yaml must define a non-empty 'authorized_targets' list."
        )
    targets = [str(t) for t in targets]

    engagement = data.get("engagement", {})
    if not isinstance(engagement, dict):
        raise ConfigError("'engagement' in scope.yaml must be a mapping.")

    return Config(
        scope=Scope(targets),
        engagement=engagement,
        shodan_api_key=os.environ.get("SHODAN_API_KEY"),
    )
