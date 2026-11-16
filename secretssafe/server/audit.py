"""Append-only, hash-chained audit log.

Each event: hash = SHA256(prev_hash | at | actor | action | target | outcome | details_json).
``verify_chain`` recomputes every hash; any edit made outside the app (the
triggers already block UPDATE/DELETE through SQLite) breaks the chain.
Details are scrubbed of anything that looks like a credential before storage.
"""
from __future__ import annotations

import hashlib
import json
import re

from ..engine.config import ScanConfig
from ..engine.redact import redact
from ..engine.scanner import scan_text
from .db import Database
from .security import iso

GENESIS = "0" * 64
SENSITIVE_KEYS = re.compile(r"(?i)(password|passwd|secret|token|code|cookie|authorization|csrf)")


def _scrub(value, key: str = ""):
    if isinstance(value, dict):
        return {k: _scrub(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v, key) for v in value]
    if isinstance(value, str):
        if SENSITIVE_KEYS.search(key) and not key.endswith(("_id", "_ids", "_count", "_hash")):
            return "[REDACTED]"
        return _redact_text(value) if _contains_secret(value) else value
    return value


def _contains_secret(text: str) -> bool:
    return any(not f.suppressed for f in scan_text(text, "audit", ScanConfig()))


def _redact_text(text: str) -> str:
    # Mask matching secret tokens before storing free text
    from ..engine.rules import RULES
    out = text
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            s = m.group(rule.group)
            out = out.replace(s, redact(s))
    from ..engine.scanner import TOKEN_ASSIGN, TOKEN_QUOTED
    for rx in (TOKEN_QUOTED.pattern % 20, TOKEN_ASSIGN.pattern % 20):
        for m in re.finditer(rx, out):
            tok = m.group(1)
            if "*" not in tok:
                out = out.replace(tok, redact(tok))
    return out


def _digest(prev: str, at: str, actor: str, action: str, target: str, outcome: str, details: str) -> str:
    h = hashlib.sha256()
    for part in (prev, at, actor, action, target, outcome, details):
        h.update(part.encode())
        h.update(b"\x1f")
    return h.hexdigest()


def record(db: Database, *, actor: str, role: str | None, action: str, outcome: str = "success",
           target: str = "", ip: str | None = None, details: dict | None = None) -> None:
    det = json.dumps(_scrub(details or {}), sort_keys=True, default=str)[:8000]
    at = iso()
    with db.tx() as c:
        row = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        h = _digest(prev, at, actor, action, target or "", outcome, det)
        c.execute("INSERT INTO audit(at, actor, role, action, target, outcome, ip, details_json, prev_hash, hash) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?)", (at, actor, role, action, target or "", outcome, ip, det, prev, h))


def verify_chain(db: Database) -> dict:
    prev = GENESIS
    rows = db.all("SELECT * FROM audit ORDER BY seq")
    for r in rows:
        expect = _digest(prev, r["at"], r["actor"], r["action"], r["target"], r["outcome"], r["details_json"])
        if r["prev_hash"] != prev or r["hash"] != expect:
            return {"valid": False, "events": len(rows), "broken_at": r["seq"]}
        prev = r["hash"]
    return {"valid": True, "events": len(rows), "head": prev}
