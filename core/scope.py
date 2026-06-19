"""Authorization scope enforcement.

This is the safety core of ReconPilot. Active modules MUST validate a target
against the loaded scope before touching it. A target that is not explicitly
authorized causes the tool to abort.
"""

from __future__ import annotations

import ipaddress


class ScopeError(Exception):
    """Raised when an active module is pointed at an out-of-scope target."""


def _as_ip(value: str) -> ipaddress._BaseAddress | None:
    """Return an IP address object if ``value`` parses as one, else ``None``."""
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _as_network(value: str) -> ipaddress._BaseNetwork | None:
    """Return an IP network if ``value`` parses as CIDR/host, else ``None``."""
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _domain_matches(target: str, authorized: str) -> bool:
    """True if ``target`` equals ``authorized`` or is a subdomain of it."""
    target = target.lower().rstrip(".")
    authorized = authorized.lower().rstrip(".")
    return target == authorized or target.endswith("." + authorized)


class Scope:
    """Holds the authorized target set and answers in-scope questions."""

    def __init__(self, authorized_targets: list[str]) -> None:
        self.raw_targets = list(authorized_targets)
        self._networks: list[ipaddress._BaseNetwork] = []
        self._domains: list[str] = []
        for entry in authorized_targets:
            network = _as_network(entry)
            if network is not None:
                self._networks.append(network)
            else:
                self._domains.append(entry.lower().rstrip("."))

    def is_in_scope(self, target: str) -> bool:
        """Return whether ``target`` (hostname or IP) is authorized."""
        ip = _as_ip(target)
        if ip is not None:
            return any(ip in net for net in self._networks)
        return any(_domain_matches(target, dom) for dom in self._domains)

    def enforce(self, target: str) -> None:
        """Raise :class:`ScopeError` if ``target`` is not in scope."""
        if not self.is_in_scope(target):
            raise ScopeError(
                f"Target '{target}' is NOT in the authorized scope.\n"
                f"Authorized targets: {', '.join(self.raw_targets)}\n"
                "Active modules refuse to run against out-of-scope targets. "
                "Add the target to scope.yaml only if you own it or have "
                "explicit written permission to test it."
            )
