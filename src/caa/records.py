"""CAA record parsing, tree resolution and issuance checks.

The presentation format is a small zone-file subset: an owner name, the
flags, the property tag and a quoted value.  Policy resolution walks the
domain tree and stops at the closest owner that publishes CAA records.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Mapping, Sequence

MALFORMED = "caa-malformed"
CRITICAL_UNKNOWN = "caa-critical-unknown"
DENIED = "caa-denied"

KNOWN_TAGS = ("issue", "issuewild", "iodef")
ISSUE_TAGS = ("issue", "issuewild")
CRITICAL_FLAG = 128

# ``owner flags tag "value"``.  The value is a quoted string; everything
# between the outer quotes is taken verbatim as the property value.
_RECORD_RE = re.compile(r'^(\S+)\s+(\d+)\s+([^\s"]+)\s+"(.*)"$')
_DOMAIN_RE = re.compile(r"^[a-z0-9_*.-]+$")


def _clean_name(value: str) -> str:
    """Normalise an owner name: drop the trailing dot and lower-case it."""
    name = str(value).strip().rstrip(".").lower()
    if not name or not _DOMAIN_RE.match(name):
        raise ValueError(MALFORMED)
    return name


def _clean_value(value: str) -> str:
    return str(value).strip()


def _record_name(record: Mapping[str, Any]) -> str:
    return str(record.get("name", "")).strip().rstrip(".").lower()


def _record_tag(record: Mapping[str, Any]) -> str:
    return str(record.get("tag", "")).strip().lower()


def _record_flags(record: Mapping[str, Any]) -> int:
    try:
        return int(record.get("flags", 0))
    except (TypeError, ValueError):
        return 0


def parse_caa(records: Sequence[Any]) -> List[Dict[str, Any]]:
    """Parse CAA presentation records into dictionaries.

    Each returned mapping describes exactly one property; no inheritance or
    tree semantics are attached at parse time.
    """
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


def _candidate_owners(domain: str) -> Iterator[str]:
    """Yield ``domain`` and each ancestor, closest first."""
    labels = domain.split(".")
    for index in range(len(labels)):
        candidate = ".".join(labels[index:])
        if candidate:
            yield candidate


def resolve_tree(
    domain: str,
    records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Find the closest CAA owner at or above ``domain``.

    Only the records of that single owner form the effective set; records
    published further up the tree are deliberately not merged in.
    """
    target = str(domain).strip().rstrip(".").lower()
    if not target:
        raise ValueError(MALFORMED)

    by_owner: Dict[str, List[Dict[str, Any]]] = {}
    for item in records or []:
        record = dict(item)
        name = _record_name(record)
        if not name:
            continue
        record["name"] = name
        by_owner.setdefault(name, []).append(record)

    for owner in _candidate_owners(target):
        if owner in by_owner:
            return {
                "owner": owner,
                "records": by_owner[owner],
                "present": True,
                "inherited": owner != target,
            }
    return {"owner": None, "records": [], "present": False, "inherited": False}


def _ca_identifier(value: Any) -> str:
    """Return the CA identifier, i.e. the text before the first semicolon."""
    return str(value).split(";", 1)[0].strip()


def _is_wildcard(domain: str) -> bool:
    return domain.split(".")[0] == "*"


def check_issue(
    domain: str,
    ca: str,
    records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Return whether ``ca`` is authorized to issue for ``domain``."""
    target = str(domain).strip().rstrip(".").lower()
    resolved = resolve_tree(target, records)
    if not resolved["present"]:
        return {"ok": True, "error": None}

    selected = resolved["records"]

    # A critical unknown property makes the whole effective set unusable.
    # Unknown properties without the critical bit are ignored.
    for item in selected:
        if _record_tag(item) not in KNOWN_TAGS and _record_flags(item) & CRITICAL_FLAG:
            return {"ok": False, "error": CRITICAL_UNKNOWN}

    # Wildcard requests consult ``issuewild`` when present and only fall back
    # to ``issue`` when no ``issuewild`` property exists in the set.
    if _is_wildcard(target):
        chosen = [item for item in selected if _record_tag(item) == "issuewild"]
        if not chosen:
            chosen = [item for item in selected if _record_tag(item) == "issue"]
    else:
        chosen = [item for item in selected if _record_tag(item) == "issue"]

    # No applicable issue property (e.g. an ``iodef``-only set) means the
    # set does not restrict issuance.
    if not chosen:
        return {"ok": True, "error": None}

    wanted = str(ca).strip().lower()
    for item in chosen:
        identifier = _ca_identifier(item.get("value", "")).lower()
        # An empty identifier permits no CA at all, so it never matches.
        if identifier and identifier == wanted:
            return {"ok": True, "error": None}
    return {"ok": False, "error": DENIED}


def batch_check(items: Sequence[Mapping[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """Check several independent domains.

    Every item is evaluated against its own records only; nothing carries
    over from one item to the next.
    """
    results: Dict[int, Dict[str, Any]] = {}
    for index, item in enumerate(items or []):
        payload: Dict[str, Any] = dict(item or {})
        results[index] = check_issue(
            payload.get("domain", ""),
            payload.get("ca", ""),
            payload.get("records", []) or [],
        )
    return results
