"""Port spec parsing for the active scanner."""

from __future__ import annotations

import pytest

from modules.active.portscan import parse_ports


def test_comma_list() -> None:
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_range_expands_inclusive() -> None:
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]


def test_mixed_dedupes_and_sorts() -> None:
    assert parse_ports("80,1-3,80,2") == [1, 2, 3, 80]


def test_reversed_range_normalized() -> None:
    assert parse_ports("5-1") == [1, 2, 3, 4, 5]


def test_out_of_range_rejected() -> None:
    with pytest.raises(ValueError):
        parse_ports("70000")
    with pytest.raises(ValueError):
        parse_ports("0")


def test_garbage_rejected() -> None:
    with pytest.raises(ValueError):
        parse_ports("abc")
