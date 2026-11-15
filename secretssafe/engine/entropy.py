"""Shannon-entropy helpers and character-set classification."""
from __future__ import annotations

import math
import re
import string
from collections import Counter

HEX_CHARS = set(string.hexdigits)
B64_CHARS = set(string.ascii_letters + string.digits + "+/=_-")

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character (0 for empty input)."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def charset(value: str) -> str:
    """Classify a token as 'hex', 'base64' or 'other'."""
    chars = set(value)
    if chars <= HEX_CHARS:
        return "hex"
    if chars <= B64_CHARS:
        return "base64"
    return "other"


def char_classes(value: str) -> int:
    """How many of lower/upper/digit/symbol classes appear."""
    return sum([
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ])


def is_uuid(value: str) -> bool:
    return bool(UUID_RE.match(value))
