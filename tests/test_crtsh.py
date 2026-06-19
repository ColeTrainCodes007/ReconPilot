"""crt.sh name extraction parser (no network)."""

from __future__ import annotations

from modules.passive.crtsh import extract_names


def test_dedupe_wildcards_and_multiline() -> None:
    entries = [
        {"name_value": "*.example.com\nwww.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "www.example.com"},
    ]
    assert extract_names(entries, "example.com") == [
        "api.example.com",
        "example.com",
        "www.example.com",
    ]


def test_filters_foreign_domains() -> None:
    entries = [
        {"name_value": "a.example.com"},
        {"name_value": "other.test.org"},
        {"name_value": "notexample.com"},  # must NOT match example.com
    ]
    assert extract_names(entries, "example.com") == ["a.example.com"]


def test_empty() -> None:
    assert extract_names([], "example.com") == []
