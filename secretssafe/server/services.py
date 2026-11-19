"""Business rules: config versions, scans/ingest, incidents, bypass, trends, export."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import secrets
import uuid
from datetime import timedelta

from ..engine.allowlist import AllowlistError, validate_entry
from ..engine.config import ConfigError, ScanConfig
from ..engine.rules import RULES_BY_ID, GENERIC_RULE_ID, SEVERITY_ORDER
from ..engine.scanner import ScanResult, scan_content, scan_text, summarize
from .db import Database
from .security import ApiError, iso, now, parse_iso, plus, token_hash

TUNABLE = ("entropy_threshold", "hex_entropy_threshold", "min_token_length", "block_severity", "disabled_rules")


def uid() -> str:
    return str(uuid.uuid4())


def ensure_default_config(db: Database) -> None:
    if not db.one("SELECT 1 FROM config_versions LIMIT 1"):
        cfg = {k: v for k, v in ScanConfig().to_dict().items() if k in TUNABLE}
        with db.tx() as c:
            c.execute("INSERT INTO config_versions(config_json, changed_by, changed_at, note) VALUES (?,?,?,?)",
                      (json.dumps(cfg), "system", iso(), "default configuration"))


def current_config(db: Database) -> tuple[int, dict]:
    row = db.one("SELECT version, config_json FROM config_versions ORDER BY version DESC LIMIT 1")
    return row["version"], json.loads(row["config_json"])


def active_allowlist(db: Database) -> list[dict]:
    today = now().date().isoformat()
    rows = db.all("SELECT * FROM allowlist WHERE active = 1 AND (expires IS NULL OR expires >= ?) ORDER BY created_at",
                  (today,))
    out = []
    for r in rows:
        e = {"type": r["type"], "value": r["value"], "reason": r["reason"]}
        if r["rule"]:
            e["rule"] = r["rule"]
        if r["expires"]:
            e["expires"] = r["expires"]
        out.append(e)
    return out


def effective_config(db: Database) -> tuple[int, ScanConfig]:
    ver, cfg = current_config(db)
    return ver, ScanConfig(**cfg, allowlist=active_allowlist(db)).validate()


def update_config(db: Database, actor: str, changes: dict, note: str) -> tuple[int, dict, dict]:
    unknown = set(changes) - set(TUNABLE)
    if unknown:
        raise ApiError(422, "VALIDATION_ERROR", "Unknown configuration keys: " + ", ".join(sorted(unknown)))
    ver, before = current_config(db)
    after = {**before, **changes}
    try:
        ScanConfig(**after).validate()
    except (ConfigError, TypeError, ValueError) as exc:
        raise ApiError(422, "INVALID_CONFIG", str(exc)) from None
    with db.tx() as c:
        cur = c.execute("INSERT INTO config_versions(config_json, changed_by, changed_at, note) VALUES (?,?,?,?)",
                        (json.dumps(after), actor, iso(), note))
        new_ver = cur.lastrowid
    return new_ver, before, after


def add_allowlist(db: Database, actor: str, entry: dict) -> str:
    try:
        validate_entry(entry)
    except AllowlistError as exc:
        raise ApiError(422, "INVALID_ALLOWLIST", str(exc)) from None
    aid = uid()
    with db.tx() as c:
        c.execute("INSERT INTO allowlist(id, type, value, rule, reason, expires, created_by, created_at) "
                  "VALUES (?,?,?,?,?,?,?,?)",
                  (aid, entry["type"], entry["value"], entry.get("rule"), entry["reason"].strip(),
                   entry.get("expires"), actor, iso()))
    return aid


FP_RE = re.compile(r"^[0-9a-f]{24}$")
REDACTED_RE = re.compile(r"^.{0,4}\*{8}$", re.S)
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
VALID_MODES = {"path", "staged", "history", "upload"}


def _clean_str(v, field: str, max_len: int) -> str:
    if not isinstance(v, str):
        raise ApiError(422, "VALIDATION_ERROR", f"Field '{field}' must be a string.")
    v = "".join(ch for ch in v if ch.isprintable())
    return v[:max_len]


def _safe_snippet(snippet: str) -> str:
    """Never trust a client to have redacted: if the server engine still sees a secret, withhold the snippet.
    (Redacted values contain '********', which no rule matches.)"""
    if any(not f.suppressed for f in scan_text(snippet, "snippet", ScanConfig())):
        return "[snippet withheld: contained unredacted content]"
    return snippet


def validate_ingest(payload: dict) -> ScanResult:
    """Validate a CLI-submitted (already redacted) scan result."""
    from ..engine.scanner import Finding
    if not isinstance(payload, dict):
        raise ApiError(422, "VALIDATION_ERROR", "Body must be a JSON object.")
    try:
        mode = payload["mode"]
        if mode not in VALID_MODES:
            raise ApiError(422, "VALIDATION_ERROR", "Field 'mode' is invalid.")
        csid = _clean_str(payload["scan_id"], "scan_id", 64)
        uuid.UUID(csid)
        findings_in = payload["findings"]
        if not isinstance(findings_in, list) or len(findings_in) > 5000:
            raise ApiError(422, "VALIDATION_ERROR", "Field 'findings' must be a list of at most 5000 items.")
        res = ScanResult(
            scan_id=csid, mode=mode, target=_clean_str(payload.get("target", ""), "target", 300),
            engine_version=_clean_str(payload["engine_version"], "engine_version", 40),
            ruleset_version=_clean_str(payload["ruleset_version"], "ruleset_version", 40),
            thresholds=payload.get("thresholds") if isinstance(payload.get("thresholds"), dict) else {},
            started_at=_clean_str(payload.get("started_at", iso()), "started_at", 40),
            duration_ms=float(payload.get("duration_ms", 0)), files_scanned=int(payload.get("files_scanned", 0)),
            files_skipped=[], findings=[])
        for i, f in enumerate(findings_in):
            if not isinstance(f, dict):
                raise ApiError(422, "VALIDATION_ERROR", f"findings[{i}] must be an object.")
            rid = f.get("rule_id")
            if rid not in RULES_BY_ID and rid != GENERIC_RULE_ID:
                raise ApiError(422, "VALIDATION_ERROR", f"findings[{i}].rule_id is unknown.")
            if f.get("severity") not in SEVERITY_ORDER:
                raise ApiError(422, "VALIDATION_ERROR", f"findings[{i}].severity is invalid.")
            if not FP_RE.match(str(f.get("fingerprint", ""))):
                raise ApiError(422, "VALIDATION_ERROR", f"findings[{i}].fingerprint is invalid.")
            red = str(f.get("redacted", ""))
            if not REDACTED_RE.match(red):
                raise ApiError(422, "UNREDACTED_VALUE", f"findings[{i}].redacted is not a redacted value.")
            commit = f.get("commit")
            if commit is not None and not SHA_RE.match(str(commit)):
                raise ApiError(422, "VALIDATION_ERROR", f"findings[{i}].commit is invalid.")
            reasons = f.get("reasons") if isinstance(f.get("reasons"), list) else []
            res.findings.append(Finding(
                rule_id=rid, rule_name=_clean_str(f.get("rule_name", rid), "rule_name", 80), severity=f["severity"],
                confidence=max(0.0, min(1.0, float(f.get("confidence", 0.5)))),
                file=_clean_str(f.get("file", ""), "file", 300), line=max(0, int(f.get("line", 0))),
                column=max(0, int(f.get("column", 0))), redacted=red, fingerprint=f["fingerprint"],
                entropy=float(f.get("entropy", 0)), length=max(0, int(f.get("length", 0))),
                reasons=[_clean_str(r, "reasons", 300) for r in reasons[:10]],
                remediation=_clean_str(f.get("remediation", ""), "remediation", 600),
                snippet=_safe_snippet(_clean_str(f.get("snippet", ""), "snippet", 200)),
                commit=commit, suppressed=bool(f.get("suppressed", False)),
                suppressed_reason=(_clean_str(f["suppressed_reason"], "suppressed_reason", 300)
                                   if f.get("suppressed_reason") else None)))
    except KeyError as exc:
        raise ApiError(422, "VALIDATION_ERROR", f"Missing field '{exc.args[0]}'.") from None
    except (TypeError, ValueError):
        raise ApiError(422, "VALIDATION_ERROR", "Malformed scan result.") from None
    return res


def store_scan(db: Database, res: ScanResult, *, source: str, user_id: str, config_version: int | None,
               config: ScanConfig) -> dict:
    """Persist a scan + findings and update incidents. Decision is recomputed server-side."""
    from ..engine.scanner import decide
    if source != "upload":
        dup = db.one("SELECT id FROM scans WHERE client_scan_id = ?", (res.scan_id,))
        if dup:
            raise ApiError(409, "DUPLICATE_SUBMISSION", "This scan result was already submitted.")
    if source != "upload":
        # Verify client allowlist entries against server records
        from ..engine import allowlist as al
        for f in res.findings:
            if f.suppressed and (f.suppressed_reason or "").startswith("allowlisted:"):
                why = al.match(config.allowlist, rule_id=f.rule_id, path=f.file, fp=f.fingerprint, line=f.snippet)
                if not why:
                    f.suppressed = False
                    f.reasons.append("client-side allowlist entry is not approved on the server; finding re-activated")
                    f.suppressed_reason = None
    res.decision, res.decision_reason = decide(res.findings, config)
    sid = uid()
    ts = iso()
    summ = summarize(res.findings)
    new_incidents, recurrences = 0, 0
    with db.tx() as c:
        c.execute("INSERT INTO scans(id, client_scan_id, source, mode, target, submitted_by, engine_version, "
                  "ruleset_version, thresholds_json, config_version, decision, decision_reason, files_scanned, "
                  "duration_ms, active_count, suppressed_count, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (sid, None if source == "upload" else res.scan_id, source, res.mode, res.target, user_id,
                   res.engine_version, res.ruleset_version, json.dumps(res.thresholds), config_version,
                   res.decision, res.decision_reason, res.files_scanned, res.duration_ms, summ["active"],
                   summ["suppressed"], ts))
        seen_fp: set[str] = set()
        for f in res.findings:
            inc_id = None
            if not f.suppressed:
                inc = c.execute("SELECT * FROM incidents WHERE fingerprint = ?", (f.fingerprint,)).fetchone()
                if inc is None:
                    inc_id = uid()
                    c.execute("INSERT INTO incidents(id, fingerprint, rule_id, rule_name, severity, status, redacted, "
                              "first_seen, last_seen, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (inc_id, f.fingerprint, f.rule_id, f.rule_name, f.severity, "open", f.redacted, ts, ts, ts))
                    c.execute("INSERT INTO incident_events(id, incident_id, actor, from_status, to_status, note, at) "
                              "VALUES (?,?,?,?,?,?,?)", (uid(), inc_id, "system", None, "open",
                                                         f"detected by {f.rule_id} in scan {sid}", ts))
                    new_incidents += 1
                else:
                    inc_id = inc["id"]
                    if f.fingerprint not in seen_fp:
                        if inc["status"] == "resolved":
                            c.execute("UPDATE incidents SET status='reopened', recurrences=recurrences+1, "
                                      "occurrences=occurrences+1, last_seen=?, resolved_at=NULL WHERE id=?", (ts, inc_id))
                            c.execute("INSERT INTO incident_events(id, incident_id, actor, from_status, to_status, note, at) "
                                      "VALUES (?,?,?,?,?,?,?)", (uid(), inc_id, "system", "resolved", "reopened",
                                                                 f"secret reappeared in scan {sid}", ts))
                            recurrences += 1
                        else:
                            c.execute("UPDATE incidents SET occurrences=occurrences+1, last_seen=? WHERE id=?", (ts, inc_id))
                seen_fp.add(f.fingerprint)
            c.execute("INSERT INTO findings(id, scan_id, incident_id, rule_id, rule_name, severity, confidence, file, "
                      "line, col, commit_sha, redacted, fingerprint, entropy, length, reasons_json, remediation, snippet, "
                      "suppressed, suppressed_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (uid(), sid, inc_id, f.rule_id, f.rule_name, f.severity, f.confidence, f.file, f.line, f.column,
                       f.commit, f.redacted, f.fingerprint, f.entropy, f.length, json.dumps(f.reasons), f.remediation,
                       f.snippet, int(f.suppressed), f.suppressed_reason, ts))
    return {"scan_id": sid, "decision": res.decision, "decision_reason": res.decision_reason,
            "summary": summ, "new_incidents": new_incidents, "recurrences": recurrences}


ALLOWED_UPLOAD_EXT = {"", ".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".json", ".yml", ".yaml", ".txt", ".cfg",
                      ".ini", ".toml", ".xml", ".properties", ".sh", ".md", ".java", ".go", ".rb", ".php", ".cs",
                      ".tf", ".conf", ".pem", ".key", ".sql", ".kt", ".swift", ".c", ".cpp", ".h", ".rs", ".dockerfile",
                      ".log", ".csv", ".gradle", ".bat", ".ps1"}
MAX_UPLOAD = 512 * 1024


def sanitize_filename(name: str) -> str:
    name = (name or "pasted.txt").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120]
    return name or "pasted.txt"


def scan_upload(db: Database, user_id: str, filename: str, data: bytes) -> dict:
    name = sanitize_filename(filename)
    ext = ("." + name.rsplit(".", 1)[1].lower()) if "." in name.lstrip(".") else ("." + name.lstrip(".").lower() if name.startswith(".") else "")
    if ext not in ALLOWED_UPLOAD_EXT:
        raise ApiError(415, "UNSUPPORTED_FILE_TYPE", "Only text/source files can be scanned.")
    if len(data) == 0:
        raise ApiError(422, "EMPTY_INPUT", "The submitted content is empty.")
    if len(data) > MAX_UPLOAD:
        raise ApiError(413, "PAYLOAD_TOO_LARGE", f"Maximum upload size is {MAX_UPLOAD // 1024} KB.")
    if b"\x00" in data[:8192]:
        raise ApiError(415, "BINARY_CONTENT", "Binary content cannot be scanned.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ApiError(415, "INVALID_ENCODING", "Content must be UTF-8 text.") from None
    ver, cfg = effective_config(db)
    res = scan_content(text, name, cfg, mode="upload")
    out = store_scan(db, res, source="upload", user_id=user_id, config_version=ver, config=cfg)
    del text, data  # Discard uploaded file content after scanning
    return out


TRANSITIONS = {
    "open": {"investigating", "rotated", "false_positive"},
    "reopened": {"investigating", "rotated", "false_positive"},
    "investigating": {"rotated", "false_positive", "open"},
    "rotated": {"resolved", "investigating"},
    "resolved": set(),
    "false_positive": {"open"},
}
ADMIN_ONLY_TARGETS = {"false_positive"}


def transition_incident(db: Database, *, incident_id: str, to: str, actor_id: str, actor_name: str, role: str,
                        note: str, confirm: bool, allowlist_fp: bool) -> dict:
    inc = db.one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    if inc is None:
        raise ApiError(404, "NOT_FOUND", "Incident not found.")
    frm = inc["status"]
    if to not in TRANSITIONS.get(frm, set()):
        raise ApiError(409, "INVALID_TRANSITION", f"Cannot move an incident from '{frm}' to '{to}'.")
    if to in ADMIN_ONLY_TARGETS and role != "admin":
        raise ApiError(403, "FORBIDDEN", "Not permitted.")
    if frm == "false_positive" and role != "admin":
        raise ApiError(403, "FORBIDDEN", "Not permitted.")
    if to in ("rotated", "resolved", "false_positive") and not confirm:
        raise ApiError(428, "CONFIRMATION_REQUIRED", "This action requires explicit confirmation.")
    if to in ("rotated", "false_positive") and len(note.strip()) < 5:
        raise ApiError(422, "NOTE_REQUIRED", "Add a note (at least 5 characters) explaining this change.")
    ts = iso()
    with db.tx() as c:
        c.execute("UPDATE incidents SET status=?, resolved_at=? WHERE id=?",
                  (to, ts if to in ("resolved", "false_positive") else None, incident_id))
        c.execute("INSERT INTO incident_events(id, incident_id, actor, from_status, to_status, note, at) "
                  "VALUES (?,?,?,?,?,?,?)", (uid(), incident_id, actor_name, frm, to, note.strip()[:500], ts))
    allow_id = None
    if to == "false_positive" and allowlist_fp:
        allow_id = add_allowlist(db, actor_name, {"type": "fingerprint", "value": inc["fingerprint"],
                                                  "reason": f"false positive (incident {incident_id[:8]}): {note.strip()[:200]}"})
    return {"incident_id": incident_id, "from": frm, "to": to, "allowlist_id": allow_id}


def request_bypass(db: Database, user_id: str, incident_ids: list[str], justification: str) -> str:
    if not incident_ids or len(incident_ids) > 50:
        raise ApiError(422, "VALIDATION_ERROR", "Select between 1 and 50 incidents.")
    if len(justification.strip()) < 20:
        raise ApiError(422, "JUSTIFICATION_REQUIRED", "Justification must be at least 20 characters.")
    fps = []
    for iid in incident_ids:
        r = db.one("SELECT fingerprint, status FROM incidents WHERE id = ?", (iid,))
        if r is None:
            raise ApiError(404, "NOT_FOUND", "Incident not found.")
        fps.append(r["fingerprint"])
    bid = uid()
    with db.tx() as c:
        c.execute("INSERT INTO bypass_requests(id, requested_by, fingerprints_json, justification, status, created_at) "
                  "VALUES (?,?,?,?,?,?)", (bid, user_id, json.dumps(sorted(set(fps))), justification.strip()[:1000],
                                           "pending", iso()))
    return bid


def decide_bypass(db: Database, *, bypass_id: str, admin_id: str, approve: bool, note: str, hours: int) -> dict:
    b = db.one("SELECT * FROM bypass_requests WHERE id = ?", (bypass_id,))
    if b is None:
        raise ApiError(404, "NOT_FOUND", "Bypass request not found.")
    if b["status"] != "pending":
        raise ApiError(409, "ALREADY_DECIDED", "This request has already been decided.")
    if b["requested_by"] == admin_id:
        raise ApiError(403, "SELF_APPROVAL", "You cannot approve your own bypass request.")
    if not 1 <= hours <= 24:
        raise ApiError(422, "VALIDATION_ERROR", "Bypass validity must be 1-24 hours.")
    code = None
    with db.tx() as c:
        if approve:
            code = "BP-" + secrets.token_hex(8).upper()
            c.execute("UPDATE bypass_requests SET status='approved', decided_by=?, decided_at=?, decision_note=?, "
                      "code_hash=?, expires_at=? WHERE id=?",
                      (admin_id, iso(), note[:500], token_hash(code), plus(hours=hours), bypass_id))
        else:
            c.execute("UPDATE bypass_requests SET status='denied', decided_by=?, decided_at=?, decision_note=? WHERE id=?",
                      (admin_id, iso(), note[:500], bypass_id))
    return {"bypass_id": bypass_id, "status": "approved" if approve else "denied", "code": code,
            "expires_at": plus(hours=hours) if approve else None}


def redeem_bypass(db: Database, *, user_id: str, code: str, fingerprints: list[str], scan_id: str | None) -> dict:
    """One-time redemption. Returns {} on any mismatch (caller responds with a generic denial)."""
    if not isinstance(code, str) or not re.fullmatch(r"BP-[0-9A-F]{16}", code):
        return {}
    if not isinstance(fingerprints, list) or not all(isinstance(f, str) and FP_RE.match(f) for f in fingerprints):
        return {}
    b = db.one("SELECT * FROM bypass_requests WHERE code_hash = ?", (token_hash(code),))
    if b is None or b["status"] != "approved" or b["requested_by"] != user_id:
        return {}
    if parse_iso(b["expires_at"]) < now():
        return {}
    approved = set(json.loads(b["fingerprints_json"]))
    if not set(fingerprints) or not set(fingerprints) <= approved:
        return {}
    with db.tx() as c:
        cur = c.execute("UPDATE bypass_requests SET status='redeemed', redeemed_at=?, redeemed_scan=? "
                        "WHERE id=? AND status='approved'", (iso(), (scan_id or "")[:64], b["id"]))
        if cur.rowcount != 1:
            return {}
    return {"ok": True, "bypass_id": b["id"]}


def trends(db: Database, days: int = 30) -> dict:
    since = iso(now() - timedelta(days=days))
    daily = db.all("SELECT substr(created_at,1,10) d, SUM(active_count) findings, "
                   "SUM(decision='BLOCK') blocked, SUM(decision='WARN') warned, SUM(decision='PASS') passed, COUNT(*) scans "
                   "FROM scans WHERE created_at >= ? GROUP BY d ORDER BY d", (since,))
    by_rule = db.all("SELECT rule_id, rule_name, COUNT(*) n FROM findings WHERE suppressed=0 AND created_at >= ? "
                     "GROUP BY rule_id ORDER BY n DESC", (since,))
    by_sev = db.all("SELECT severity, COUNT(*) n FROM findings WHERE suppressed=0 AND created_at >= ? GROUP BY severity",
                    (since,))
    by_status = db.all("SELECT status, COUNT(*) n FROM incidents GROUP BY status")
    inc = db.one("SELECT COUNT(*) total, SUM(recurrences>0) recurring, SUM(recurrences) recurrences, "
                 "SUM(status='false_positive') fp, SUM(status IN ('resolved','false_positive')) closed FROM incidents")
    mttr = db.all("SELECT first_seen, resolved_at FROM incidents WHERE status='resolved' AND resolved_at IS NOT NULL")
    hrs = [(parse_iso(r["resolved_at"]) - parse_iso(r["first_seen"])).total_seconds() / 3600 for r in mttr]
    byp = db.one("SELECT COUNT(*) total, SUM(status IN ('approved','redeemed')) approved, SUM(status='redeemed') redeemed, "
                 "SUM(status='denied') denied, SUM(status='pending') pending FROM bypass_requests")
    lat = db.one("SELECT AVG(duration_ms) avg_ms, MAX(duration_ms) max_ms FROM scans WHERE created_at >= ?", (since,))
    total = inc["total"] or 0
    return {
        "days": days,
        "daily": [dict(r) for r in daily],
        "by_rule": [dict(r) for r in by_rule],
        "by_severity": {r["severity"]: r["n"] for r in by_sev},
        "incidents_by_status": {r["status"]: r["n"] for r in by_status},
        "incidents_total": total,
        "recurrence_rate": round((inc["recurring"] or 0) / total, 3) if total else 0.0,
        "recurrences": inc["recurrences"] or 0,
        "false_positive_rate": round((inc["fp"] or 0) / (inc["closed"] or 1), 3) if inc["closed"] else 0.0,
        "mttr_hours": round(sum(hrs) / len(hrs), 2) if hrs else None,
        "bypasses": {k: (byp[k] or 0) for k in ("total", "approved", "redeemed", "denied", "pending")},
        "scan_latency_ms": {"avg": round(lat["avg_ms"] or 0, 2), "max": round(lat["max_ms"] or 0, 2)},
    }


def export_report(db: Database, fmt: str, days: int, generated_by: str) -> tuple[bytes, str, str]:
    since = iso(now() - timedelta(days=days))
    ver, cfg = current_config(db)
    scans = [dict(r) for r in db.all(
        "SELECT id, source, mode, target, decision, decision_reason, engine_version, ruleset_version, config_version, "
        "active_count, suppressed_count, duration_ms, created_at FROM scans WHERE created_at >= ? ORDER BY created_at",
        (since,))]
    findings = [dict(r) for r in db.all(
        "SELECT scan_id, incident_id, rule_id, rule_name, severity, confidence, file, line, commit_sha, redacted, "
        "fingerprint, entropy, snippet, suppressed, suppressed_reason, created_at FROM findings WHERE created_at >= ? "
        "ORDER BY created_at", (since,))]
    incidents = [dict(r) for r in db.all(
        "SELECT id, fingerprint, rule_id, severity, status, redacted, first_seen, last_seen, occurrences, recurrences, "
        "resolved_at FROM incidents ORDER BY first_seen")]
    meta = {"report": "SecretsSafe sanitized report", "generated_at": iso(), "generated_by": generated_by,
            "window_days": days, "config_version": ver, "config": cfg,
            "note": "All credential values are redacted; fingerprints are truncated SHA-256 and do not reveal secrets."}
    stamp = now().strftime("%Y%m%d-%H%M%S")
    if fmt == "json":
        body = {"meta": meta, "trends": trends(db, days), "scans": scans, "incidents": incidents, "findings": findings}
        raw = json.dumps(body, indent=2, default=str).encode()
        digest = hashlib.sha256(raw).hexdigest()
        return raw, "application/json", f"secretssafe-report-{stamp}-{digest[:8]}.json"
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([f"# {meta['report']} | generated {meta['generated_at']} by {generated_by} | config v{ver}"])
    cols = ["created_at", "scan_id", "incident_id", "rule_id", "rule_name", "severity", "confidence", "file", "line",
            "commit_sha", "redacted", "fingerprint", "entropy", "snippet", "suppressed", "suppressed_reason"]
    w.writerow(cols)
    for f in findings:
        w.writerow([_csv_safe(f.get(c)) for c in cols])
    raw = buf.getvalue().encode()
    return raw, "text/csv", f"secretssafe-findings-{stamp}.csv"


def _csv_safe(v):
    """Neutralise spreadsheet formula injection in exported cells."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v
