"""Public smoke tests for CAA parsing and issuance checks."""

from __future__ import annotations

from caa import batch_check, check_issue, parse_caa, resolve_tree


def _rec(name: str, flags: int, tag: str, value: str) -> str:
    return f'{name} {flags} {tag} "{value}"'


def test_records_are_case_insensitive() -> None:
    records = parse_caa([_rec("WWW.Example.COM.", 0, "ISSUE", "CA.TEST")])
    assert records == [
        {"name": "www.example.com", "flags": 0, "tag": "issue", "value": "CA.TEST"}
    ]
    assert check_issue("www.example.com", "ca.test", records)["ok"] is True


def test_issuewild_denies_wildcard_issuance() -> None:
    records = parse_caa(
        [
            _rec("example.com", 0, "issue", "ca.test"),
            _rec("example.com", 0, "issuewild", ""),
        ]
    )
    result = check_issue("*.example.com", "ca.test", records)
    assert result["ok"] is False
    assert result["error"] == "caa-denied"


def test_unknown_non_critical_property_is_ignored() -> None:
    records = parse_caa(
        [
            _rec("example.com", 0, "issue", "ca.test"),
            _rec("example.com", 0, "future", "opaque"),
        ]
    )
    assert check_issue("example.com", "ca.test", records)["ok"] is True


def test_closest_owner_wins_over_parent() -> None:
    records = parse_caa(
        [
            _rec("example.com", 0, "issue", "ca.test"),
            _rec("sub.example.com", 0, "issue", "other.test"),
        ]
    )
    result = check_issue("sub.example.com", "ca.test", records)
    assert result["ok"] is False
    assert result["error"] == "caa-denied"


def test_batch_checks_are_isolated() -> None:
    allow = parse_caa([_rec("a.test", 0, "issue", "ca.test")])
    deny = parse_caa([_rec("a.test", 0, "issue", "other.test")])
    items = [
        {"domain": "a.test", "ca": "ca.test", "records": allow},
        {"domain": "a.test", "ca": "ca.test", "records": deny},
    ]
    result = batch_check(items)
    assert result[0]["ok"] is True
    assert result[1]["ok"] is False