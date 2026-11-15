"""Redaction and fingerprinting. Raw secrets never leave the engine.

* ``redact(value)`` keeps at most a 4-char prefix (which identifies the key
  *type*, e.g. ``AKIA``/``ghp_``) and masks the rest with a fixed-width mask,
  so the length of the secret is not revealed either.
* ``fingerprint(value)`` is a truncated SHA-256 with a domain-separation
  prefix. It lets the allowlist, incidents and recurrence tracking refer to a
  secret without storing it.
"""
from __future__ import annotations

import hashlib

MASK = "*" * 8
FP_PREFIX = b"secretssafe:fp:v1:"


def redact(value: str) -> str:
    if len(value) <= 8:
        return MASK
    keep = 4 if len(value) >= 16 else 2
    return value[:keep] + MASK


def fingerprint(value: str) -> str:
    return hashlib.sha256(FP_PREFIX + value.encode("utf-8", "replace")).hexdigest()[:24]


def redact_line(line: str, secret: str, max_len: int = 160) -> str:
    """Return the source line with the secret replaced, trimmed for display."""
    out = line.replace(secret, redact(secret)).strip()
    if len(out) > max_len:
        out = out[: max_len - 1] + "…"
    return out
