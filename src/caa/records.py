"""CAA record parsing, tree resolution and issuance checks.

The presentation format is a small zone-file subset: an owner name, the
flags, the property tag and a quoted value.  Policy resolution walks the
domain tree and stops at the closest owner that publishes CAA records.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Sequence

MALFORMED = "caa-malformed"
CRITICAL_UNKNOWN = "caa-critical-unknown"
DENIED = "caa-denied"

KNOWN_TAGS = ("issue", "issuewild", "iodef")

_RECORD_RE = re.compile(r"^(\S+)\s+(\d+)\s+([A-Za-z0-9]+)\s+(.*)$")
_DOMAIN_RE = re.compile(r"^[a-z0-9_*.-]+$")


def _clean_name(value: str) -> str:
    name = str(value).strip().rstrip(".").lower()
    if not name or not _DOMAIN_RE.match(name):
        raise ValueError(MALFORMED)
    return name


def _clean_value(value: str) -> str:
    text = str(value).strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    return text


def parse_caa(records: Sequence[Any]) -> List[Dict[str, Any]]:
    """Parse CAA presentation records into dictionaries."""
    parsed: List[Dict[str, Any]] = []
    for item in records or []:
        if not isinstance(item, str):
            raise ValueError(MALFORMED)
        match = _RECORD_RE.match(item.strip())
        if match is None:
            raise ValueError(MALFORMED)
        owner, flags_text, tag_text, value_text = match.groups()
        try:
            flags = int(flags_text)
        except ValueError:
            raise ValueError(MALFORMED) from None
        if not 0 <= flags <= 255:
            raise ValueError(MALFORMED)
        tag = tag_text.strip().lower()
        if not tag:
            raise ValueError(MALFORMED)
        parsed.append(
            {
                "name": _clean_name(owner),
                "flags": flags,
                "tag": tag,
                "value": _clean_value(value_text),
            }
        )
    return parsed


def resolve_tree(
    domain: str,
    records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Find the closest CAA owner at or above ``domain``."""
    target = str(domain).strip().rstrip(".").lower()
    if not target:
        raise ValueError(MALFORMED)
    matches = [
        dict(item)
        for item in records or []
        if item.get("name") == target
        or target.endswith("." + str(item.get("name", "")))
        or target.endswith(str(item.get("name", "")))
    ]
    if not matches:
        return {"owner": None, "records": [], "present": False, "inherited": False}
    return {
        "owner": target,
        "records": matches,
        "present": True,
        "inherited": any(str(item.get("name")) != target for item in matches),
    }


def _ca_identifier(value: str) -> str:
    return str(value).split(";", 1)[0].strip()


def check_issue(
    domain: str,
    ca: str,
    records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Return whether ``ca`` is authorized to issue for ``domain``."""
    resolved = resolve_tree(domain, records)
    selected = resolved["records"]
    if not resolved["present"]:
        return {"ok": True, "error": None}

    if any(
        (int(item.get("flags", 0)) & 64) and item.get("tag") not in KNOWN_TAGS
        for item in selected
    ):
        return {"ok": False, "error": CRITICAL_UNKNOWN}
    if any(item.get("tag") not in KNOWN_TAGS for item in selected):
        return {"ok": False, "error": "caa-unknown-property"}

    target = str(domain).strip().rstrip(".").lower()
    wildcard = target.startswith("*.")
    wanted = "issue"
    chosen = [item for item in selected if item.get("tag") == wanted]
    if not chosen:
        return {"ok": True, "error": None}

    wanted_ca = str(ca).strip().lower()
    names = [_ca_identifier(chosen[0].get("value", ""))]
    names = [name for name in names if name]
    if any(name == wanted_ca for name in names):
        return {"ok": True, "error": None}
    return {
        "ok": False,
        "error": DENIED + ":" + str(chosen[0].get("value", "")),
    }


def batch_check(items: Sequence[Mapping[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """Check several independent domains."""
    results: Dict[int, Dict[str, Any]] = {}
    shared: List[Dict[str, Any]] = []
    for index, item in enumerate(items or []):
        payload: Dict[str, Any] = dict(item or {})
        shared.extend(payload.get("records", []) or [])
        results[index] = check_issue(
            payload.get("domain", ""),
            payload.get("ca", ""),
            shared,
        )
    return results