"""Allowlist: suppress known-benign findings in an auditable way.

Entry types (every entry needs a ``reason``; ``expires`` is optional ISO date):

* ``{"type": "fingerprint", "value": "<24-hex fp>"}``  — one specific value, anywhere.
* ``{"type": "path", "value": "tests/fixtures/**"}``    — glob on the file path.
* ``{"type": "rule_path", "rule": "SS100", "value": "docs/**"}`` — one rule in matching paths.

Inline pragma: a line containing ``secretssafe:allow`` is suppressed (and the
finding is still reported as allowlisted so it is visible in evidence).

Allowlisting never stores the secret itself — only its fingerprint.
"""
from __future__ import annotations

import fnmatch
import re
from datetime import date

from .rules import GENERIC_RULE_ID, RULES_BY_ID

PRAGMA = "secretssafe:allow"
FP_RE = re.compile(r"^[0-9a-f]{24}$")
TYPES = {"fingerprint", "path", "rule_path"}


class AllowlistError(ValueError):
    pass


def validate_entry(e: dict) -> dict:
    if not isinstance(e, dict):
        raise AllowlistError("allowlist entry must be an object")
    t = e.get("type")
    if t not in TYPES:
        raise AllowlistError("allowlist type must be fingerprint, path or rule_path")
    v = e.get("value")
    if not isinstance(v, str) or not v or len(v) > 300:
        raise AllowlistError("allowlist value must be a non-empty string (<=300 chars)")
    if t == "fingerprint" and not FP_RE.match(v):
        raise AllowlistError("fingerprint must be 24 lowercase hex chars")
    if t == "rule_path" and e.get("rule") not in set(RULES_BY_ID) | {GENERIC_RULE_ID}:
        raise AllowlistError("rule_path entry needs a valid rule id")
    reason = e.get("reason")
    if not isinstance(reason, str) or len(reason.strip()) < 3 or len(reason) > 500:
        raise AllowlistError("allowlist entry needs a reason (3-500 chars)")
    if e.get("expires"):
        try:
            date.fromisoformat(e["expires"])
        except (TypeError, ValueError):
            raise AllowlistError("expires must be an ISO date YYYY-MM-DD") from None
    return e


def _norm(path: str) -> str:
    p = (path or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _active(e: dict, today: date) -> bool:
    exp = e.get("expires")
    return not exp or date.fromisoformat(exp) >= today


def match(entries: list[dict], *, rule_id: str, path: str, fp: str, line: str,
          today: date | None = None) -> str | None:
    """Return the reason string if the finding is allowlisted, else None."""
    today = today or date.today()
    if PRAGMA in line:
        return "inline pragma 'secretssafe:allow'"
    p = _norm(path)
    for e in entries:
        if not _active(e, today):
            continue
        t, v = e["type"], e["value"]
        if t == "fingerprint" and v == fp:
            return f"fingerprint allowlisted: {e['reason']}"
        if t == "path" and fnmatch.fnmatch(p, v):
            return f"path '{v}' allowlisted: {e['reason']}"
        if t == "rule_path" and e.get("rule") == rule_id and fnmatch.fnmatch(p, v):
            return f"rule {rule_id} allowlisted for '{v}': {e['reason']}"
    return None
