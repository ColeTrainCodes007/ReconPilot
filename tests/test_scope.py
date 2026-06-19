"""Scope enforcement is the safety core — test it hard."""

from __future__ import annotations

import pytest

from core.scope import Scope, ScopeError


@pytest.fixture
def scope() -> Scope:
    return Scope(["example.com", "10.0.0.0/24", "203.0.113.5"])


def test_exact_domain_in_scope(scope: Scope) -> None:
    assert scope.is_in_scope("example.com")


def test_subdomain_in_scope(scope: Scope) -> None:
    assert scope.is_in_scope("api.example.com")
    assert scope.is_in_scope("deep.nested.example.com")


def test_sibling_domain_not_in_scope(scope: Scope) -> None:
    # Must not match a domain that merely ends with the same letters.
    assert not scope.is_in_scope("notexample.com")
    assert not scope.is_in_scope("example.com.evil.net")


def test_ip_in_cidr(scope: Scope) -> None:
    assert scope.is_in_scope("10.0.0.42")
    assert not scope.is_in_scope("10.0.1.42")


def test_single_ip(scope: Scope) -> None:
    assert scope.is_in_scope("203.0.113.5")
    assert not scope.is_in_scope("203.0.113.6")


def test_enforce_raises_on_miss(scope: Scope) -> None:
    with pytest.raises(ScopeError):
        scope.enforce("evil.test")


def test_enforce_passes_in_scope(scope: Scope) -> None:
    scope.enforce("api.example.com")  # should not raise
