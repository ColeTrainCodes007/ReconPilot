"""Result normalization and serialization."""

from __future__ import annotations

from core.results import Result


def test_defaults_and_timestamp() -> None:
    r = Result(module="crtsh", target="example.com", type="subdomain",
               value="api.example.com")
    assert r.metadata == {}
    assert r.timestamp.endswith("+00:00")  # UTC ISO-8601


def test_to_dict_round_trips_fields() -> None:
    r = Result(module="portscan", target="host", type="port", value="80",
               metadata={"state": "open"})
    d = r.to_dict()
    assert d["module"] == "portscan"
    assert d["value"] == "80"
    assert d["metadata"] == {"state": "open"}
    assert set(d) == {"module", "target", "type", "value", "metadata", "timestamp"}


def test_independent_metadata_defaults() -> None:
    # default_factory must not share one dict across instances.
    a = Result("m", "t", "ty", "v")
    b = Result("m", "t", "ty", "v")
    a.metadata["x"] = 1
    assert b.metadata == {}
