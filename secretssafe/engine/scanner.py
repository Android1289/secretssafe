"""Core scanning engine: pattern rules + entropy rule + allowlist + decision.

Pure functions over text; no I/O except ``scan_path``. Every finding carries
the rule, thresholds and the list of reasons that produced it, so a decision
can be reproduced from the stored result.
"""
from __future__ import annotations

import os
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import ENGINE_VERSION
from . import allowlist as al
from .config import ScanConfig
from .entropy import char_classes, charset, is_uuid, shannon_entropy
from .redact import fingerprint, redact
from .rules import (GENERIC_REMEDIATION, GENERIC_RULE_ID, GENERIC_RULE_NAME, RULES,
                    RULESET_VERSION, SEVERITY_ORDER)

MAX_LINE_SCAN = 4000

PLACEHOLDER_MARKERS = ("example", "changeme", "change_me", "your_", "your-", "yourkey", "xxxx",
                       "placeholder", "dummy", "redacted", "<", "${", "{{", "%(", "process.env",
                       "os.environ", "getenv", "****", "replace_me", "insert_", "fake_key_here")
SECRET_CONTEXT = re.compile(r"(?i)(secret|passw|pwd|token|api[_-]?key|apikey|auth|credential|private|signing)")
BENIGN_CONTEXT = re.compile(r"(?i)(integrity|checksum|sha(1|256|384|512)?\b|hash|digest|commit|etag|revision|"
                            r"git_?rev|uuid|guid|object_?id|data:image|font|glyph|base64,|sri)")

IDENTIFIER_VALUE = re.compile(r"^[a-z_][a-z0-9_]*(?:[.:/][a-z_][a-z0-9_]*)+$")
TOKEN_QUOTED = re.compile(r"""['"`]([A-Za-z0-9+/=_\-]{%d,})['"`]""")
TOKEN_ASSIGN = re.compile(r"""[=:]\s*([A-Za-z0-9+/=_\-]{%d,})(?![A-Za-z0-9+/=_\-])""")


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    confidence: float
    file: str
    line: int
    column: int
    redacted: str
    fingerprint: str
    entropy: float
    length: int
    reasons: list[str]
    remediation: str
    snippet: str
    commit: str | None = None
    suppressed: bool = False
    suppressed_reason: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    scan_id: str
    mode: str
    target: str
    engine_version: str
    ruleset_version: str
    thresholds: dict
    started_at: str
    duration_ms: float
    files_scanned: int
    files_skipped: list[dict]
    findings: list[Finding]
    decision: str = "PASS"
    decision_reason: str = ""

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["summary"] = summarize(self.findings)
        return d


def summarize(findings: list[Finding]) -> dict:
    active = [f for f in findings if not f.suppressed]
    by_sev: dict[str, int] = {}
    for f in active:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {"active": len(active), "suppressed": len(findings) - len(active), "by_severity": by_sev}


def _is_placeholder(value: str) -> str | None:
    low = value.lower()
    for m in PLACEHOLDER_MARKERS:
        if m in low:
            return f"value contains placeholder marker '{m}'"
    if len(set(value)) <= 3:
        return "value is a repeated-character filler"
    return None


def _looks_like_path(tok: str) -> bool:
    if tok.count("/") < 2:
        return False
    parts = [p for p in tok.split("/") if p]
    return all(p.replace("-", "").replace("_", "").isalnum() and len(p) <= 24 and not p.isupper() for p in parts) \
        and sum(c.isdigit() for c in tok) <= 3


def _confidence(base: float, ent: float, keyword: bool) -> float:
    c = base + (0.1 if keyword else 0.0) + max(0.0, min(0.15, (ent - 3.5) * 0.1))
    return round(min(0.99, c), 2)


def scan_text(text: str, path: str, config: ScanConfig, *, commit: str | None = None,
              line_numbers: list[int] | None = None) -> list[Finding]:
    """Scan text. ``line_numbers`` maps each line to its real number (for diffs)."""
    lines = text.splitlines()
    out: list[Finding] = []
    disabled = set(config.disabled_rules)
    for idx, raw_line in enumerate(lines):
        line_no = line_numbers[idx] if line_numbers else idx + 1
        line = raw_line[:MAX_LINE_SCAN]
        hits: list[tuple] = []
        spans: list[tuple[int, int]] = []
        keyword = bool(SECRET_CONTEXT.search(line))

        for rule in RULES:
            if rule.id in disabled:
                continue
            for m in rule.pattern.finditer(line):
                secret = m.group(rule.group)
                spans.append(m.span())
                if any(secret in h[3] or h[3] in secret for h in hits):
                    continue  # Skip matches already reported by a more specific rule
                ent = shannon_entropy(secret)
                reasons = [f"matched pattern rule {rule.id} ({rule.name})"]
                if rule.id in ("SS012", "SS015") and IDENTIFIER_VALUE.match(secret):
                    continue
                if rule.min_entropy and ent < rule.min_entropy:
                    reasons.append(f"entropy {ent:.2f} below rule minimum {rule.min_entropy}; not reported")
                    continue
                if rule.min_entropy:
                    reasons.append(f"entropy {ent:.2f} >= rule minimum {rule.min_entropy}")
                base = 0.95 if rule.severity == "critical" else 0.8
                if rule.id == "SS012":
                    base = 0.6
                hits.append((rule.id, rule.name, rule.remediation, secret, m.start(rule.group) + 1,
                             reasons, _confidence(base, ent, keyword), rule.severity, ent))

        if GENERIC_RULE_ID not in disabled:
            n = config.min_token_length
            seen: set[str] = set()
            for rx in (re.compile(TOKEN_QUOTED.pattern % n), re.compile(TOKEN_ASSIGN.pattern % n)):
                for m in rx.finditer(line):
                    tok = m.group(1)
                    s, e = m.span(1)
                    if tok in seen or any(a <= s < b or a < e <= b for a, b in spans):
                        continue
                    seen.add(tok)
                    ent = shannon_entropy(tok)
                    cs = charset(tok)
                    if is_uuid(tok) or _looks_like_path(tok):
                        continue
                    if not any(c.isdigit() for c in tok) or not any(c.isalpha() for c in tok):
                        continue
                    benign = BENIGN_CONTEXT.search(line)
                    if cs == "hex":
                        if not keyword or ent < config.hex_entropy_threshold:
                            continue
                        thr = config.hex_entropy_threshold
                    else:
                        if char_classes(tok) < 2:
                            continue
                        thr = config.entropy_threshold - (0.3 if keyword else 0.0)
                        if ent < thr:
                            continue
                    if benign and not keyword:
                        continue
                    reasons = [f"token length {len(tok)} >= {n}",
                               f"{cs} charset, Shannon entropy {ent:.2f} >= threshold {thr:.2f}"]
                    if keyword:
                        reasons.append("credential keyword on the same line")
                    sev = "high" if keyword else "medium"
                    hits.append((GENERIC_RULE_ID, GENERIC_RULE_NAME, GENERIC_REMEDIATION, tok, s + 1,
                                 reasons, _confidence(0.45, ent, keyword), sev, ent))
                    spans.append((s, e))

        if not hits:
            continue
        # Redact every secret found on this line in the shared snippet
        snippet = line
        for h in hits:
            snippet = snippet.replace(h[3], redact(h[3]))
        snippet = snippet.strip()
        if len(snippet) > 160:
            snippet = snippet[:159] + "…"
        for rid, rname, remediation, secret, col, reasons, conf, sev, ent in hits:
            fp = fingerprint(secret)
            f = Finding(rule_id=rid, rule_name=rname, severity=sev, confidence=conf, file=path, line=line_no,
                        column=col, redacted=redact(secret), fingerprint=fp, entropy=round(ent, 3),
                        length=len(secret), reasons=reasons, remediation=remediation, snippet=snippet,
                        commit=commit)
            ph = _is_placeholder(secret)
            if ph:
                f.suppressed, f.suppressed_reason = True, "benign placeholder: " + ph
            else:
                why = al.match(config.allowlist, rule_id=rid, path=path, fp=fp, line=raw_line)
                if why:
                    f.suppressed, f.suppressed_reason = True, "allowlisted: " + why
            out.append(f)
    return out


def decide(findings: list[Finding], config: ScanConfig) -> tuple[str, str]:
    active = [f for f in findings if not f.suppressed]
    if not active:
        sup = len(findings)
        return "PASS", ("no credentials detected" if not sup else f"no active findings ({sup} suppressed by allowlist/placeholder rules)")
    block_at = SEVERITY_ORDER[config.block_severity]
    blocking = [f for f in active if SEVERITY_ORDER[f.severity] >= block_at]
    if blocking:
        ids = sorted({f.rule_id for f in blocking})
        return "BLOCK", f"{len(blocking)} finding(s) at or above '{config.block_severity}' severity ({', '.join(ids)})"
    return "WARN", f"{len(active)} finding(s) below block severity '{config.block_severity}'"


def new_result(mode: str, target: str, config: ScanConfig) -> ScanResult:
    return ScanResult(
        scan_id=str(uuid.uuid4()), mode=mode, target=target, engine_version=ENGINE_VERSION,
        ruleset_version=RULESET_VERSION,
        thresholds={"entropy_threshold": config.entropy_threshold,
                    "hex_entropy_threshold": config.hex_entropy_threshold,
                    "min_token_length": config.min_token_length, "block_severity": config.block_severity,
                    "disabled_rules": list(config.disabled_rules), "allowlist_entries": len(config.allowlist)},
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), duration_ms=0.0,
        files_scanned=0, files_skipped=[], findings=[])


def finish(result: ScanResult, config: ScanConfig, t0: float) -> ScanResult:
    result.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    result.decision, result.decision_reason = decide(result.findings, config)
    return result


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def scan_content(content: str, name: str, config: ScanConfig, mode: str = "upload") -> ScanResult:
    t0 = time.perf_counter()
    res = new_result(mode, name, config)
    res.findings = scan_text(content, name, config)
    res.files_scanned = 1
    return finish(res, config, t0)


def scan_path(target: str, config: ScanConfig) -> ScanResult:
    t0 = time.perf_counter()
    root = Path(target)
    res = new_result("path", str(target), config)
    if not root.exists():
        raise FileNotFoundError(target)
    files = [root] if root.is_file() else []
    if root.is_dir():
        skip = set(config.skip_dirs)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in skip)
            files.extend(Path(dirpath) / f for f in sorted(filenames))
    base = root if root.is_dir() else root.parent
    for fp in files:
        rel = fp.relative_to(base).as_posix() if fp != base else fp.name
        if fp.is_symlink():
            res.files_skipped.append({"file": rel, "reason": "symlink"})
            continue
        try:
            size = fp.stat().st_size
            if size > config.max_file_bytes:
                res.files_skipped.append({"file": rel, "reason": f"larger than {config.max_file_bytes} bytes"})
                continue
            data = fp.read_bytes()
        except OSError as exc:
            res.files_skipped.append({"file": rel, "reason": f"unreadable ({exc.__class__.__name__})"})
            continue
        if is_binary(data):
            res.files_skipped.append({"file": rel, "reason": "binary"})
            continue
        res.files_scanned += 1
        res.findings.extend(scan_text(data.decode("utf-8", "replace"), rel, config))
    return finish(res, config, t0)
