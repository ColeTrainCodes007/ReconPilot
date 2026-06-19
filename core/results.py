"""Normalized result data model shared by every module.

Every module — passive or active — emits a list of :class:`Result` objects so
the orchestrator and reporters can treat all findings uniformly regardless of
which module produced them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class Result:
    """A single normalized recon finding.

    Attributes:
        module: Name of the module that produced this result (e.g. ``"crtsh"``).
        target: The target the module was run against.
        type: Short category of the finding (e.g. ``"subdomain"``, ``"port"``,
            ``"dns_record"``, ``"http_header"``).
        value: The primary value of the finding (a subdomain, an IP, a port).
        metadata: Optional structured extras (record class, banner text, etc.).
        timestamp: UTC ISO-8601 time the result was created.
    """

    module: str
    target: str
    type: str
    value: str
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this result."""
        return {
            "module": self.module,
            "target": self.target,
            "type": self.type,
            "value": self.value,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }
