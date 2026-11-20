"""SecretsSafe API + dashboard server (FastAPI).

Layering: routes here handle authN/authZ, input validation and safe errors;
business rules live in ``services``; detection lives in ``secretssafe.engine``;
persistence in ``db``; audit in ``audit``.
"""
from __future__ import annotations

import hmac
import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, File, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import ENGINE_VERSION, __version__
from ..engine.rules import RULESET_VERSION, rule_catalog
from . import audit, services
from .db import Database
from .security import (DUMMY_HASH, ApiError, RateLimiter, hash_password, iso, new_token, now, parse_iso,
                       password_policy, plus, token_hash, verify_password)

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
SESSION_COOKIE = "ss_session"
IDLE_MINUTES = 30
ABSOLUTE_HOURS = 8
MAX_BODY = 2 * 1024 * 1024
LOCK_AFTER = 5
LOCK_MINUTES = 15


@dataclass
class Principal:
    user_id: str
    username: str
    role: str
    via: str
    csrf: str | None = None


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class PasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class TextScanIn(BaseModel):
    filename: str = Field(default="pasted.txt", max_length=200)
    content: str = Field(min_length=1, max_length=services.MAX_UPLOAD)


class TransitionIn(BaseModel):
    to: Literal["open", "investigating", "rotated", "resolved", "false_positive"]
    note: str = Field(default="", max_length=500)
    confirm: bool = False
    allowlist: bool = False


class BypassIn(BaseModel):
    incident_ids: list[str] = Field(min_length=1, max_length=50)
    justification: str = Field(min_length=1, max_length=1000)


class BypassDecisionIn(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=500)
    hours: int = Field(default=4, ge=1, le=24)
    confirm: bool = False


class RedeemIn(BaseModel):
    code: str = Field(min_length=1, max_length=64)
    fingerprints: list[str] = Field(max_length=500)
    scan_id: str | None = Field(default=None, max_length=64)


class ConfigIn(BaseModel):
    changes: dict
    note: str = Field(min_length=3, max_length=300)
    confirm: bool = False


class AllowIn(BaseModel):
    type: Literal["fingerprint", "path", "rule_path"]
    value: str = Field(min_length=1, max_length=300)
    rule: str | None = Field(default=None, max_length=10)
    reason: str = Field(min_length=3, max_length=500)
    expires: str | None = Field(default=None, max_length=10)
    confirm: bool = False


class ConfirmIn(BaseModel):
    confirm: bool = False


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "analyst", "viewer"]
    confirm: bool = False


class TokenIn(BaseModel):
    label: str = Field(min_length=1, max_length=60)


def create_app(db_path: str | None = None, *, cookie_secure: bool | None = None) -> FastAPI:
    db_path = db_path or os.environ.get("SECRETSSAFE_DB", "data/secretssafe.db")
    if cookie_secure is None:
        cookie_secure = os.environ.get("SECRETSSAFE_COOKIE_SECURE", "0") == "1"
    db = Database(db_path)
    services.ensure_default_config(db)
    limiter = RateLimiter()

    app = FastAPI(title="SecretsSafe", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db, app.state.limiter = db, limiter

    @app.middleware("http")
    async def guard(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and (not cl.isdigit() or int(cl) > MAX_BODY):
            return _err(413, "PAYLOAD_TOO_LARGE", "Request body is too large.")
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                                   "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                                                   "form-action 'self'")
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.exception_handler(ApiError)
    async def _api_err(request: Request, exc: ApiError):
        return _err(exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _val_err(request: Request, exc: RequestValidationError):
        fields = sorted({".".join(str(p) for p in e.get("loc", [])[1:]) or "body" for e in exc.errors()})
        return _err(422, "VALIDATION_ERROR", "Invalid input in: " + ", ".join(fields)[:300])

    @app.exception_handler(StarletteHTTPException)
    async def _http_err(request: Request, exc: StarletteHTTPException):
        codes = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}
        return _err(exc.status_code, codes.get(exc.status_code, "HTTP_ERROR"),
                    "Not found." if exc.status_code == 404 else "Request not allowed.")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        ref = uuid.uuid4().hex[:12]
        try:
            audit.record(db, actor="system", role=None, action="server_error", outcome="failure",
                         target=request.url.path[:200], ip=_ip(request),
                         details={"ref": ref, "type": exc.__class__.__name__})
        except Exception:  # noqa: BLE001
            pass
        return _err(500, "INTERNAL_ERROR", f"Something went wrong. Reference: {ref}")

    def principal(request: Request) -> Principal:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            row = db.one("SELECT t.id tid, u.id, u.username, u.role, u.active FROM api_tokens t JOIN users u "
                         "ON u.id = t.user_id WHERE t.token_hash = ? AND t.revoked = 0", (token_hash(tok),))
            if row is None or not row["active"]:
                raise ApiError(401, "UNAUTHENTICATED", "Authentication required.")
            with db.tx() as c:
                c.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (iso(), row["tid"]))
            return Principal(row["id"], row["username"], row["role"], "token")
        sid = request.cookies.get(SESSION_COOKIE)
        if not sid:
            raise ApiError(401, "UNAUTHENTICATED", "Authentication required.")
        row = db.one("SELECT s.*, u.username, u.role, u.active FROM sessions s JOIN users u ON u.id = s.user_id "
                     "WHERE s.id_hash = ?", (token_hash(sid),))
        t = now()
        if row is None or not row["active"] or parse_iso(row["expires_at"]) < t or \
                (t - parse_iso(row["last_seen"])).total_seconds() > IDLE_MINUTES * 60:
            if row is not None:
                with db.tx() as c:
                    c.execute("DELETE FROM sessions WHERE id_hash = ?", (row["id_hash"],))
            raise ApiError(401, "SESSION_EXPIRED", "Your session has expired. Please sign in again.")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            sent = request.headers.get("x-csrf-token", "")
            if not hmac.compare_digest(sent, row["csrf"]):
                audit.record(db, actor=row["username"], role=row["role"], action="csrf_rejected", outcome="denied",
                             target=request.url.path, ip=_ip(request))
                raise ApiError(403, "CSRF_FAILED", "Security token missing or invalid. Reload the page.")
        with db.tx() as c:
            c.execute("UPDATE sessions SET last_seen=? WHERE id_hash=?", (iso(t), row["id_hash"]))
        return Principal(row["user_id"], row["username"], row["role"], "session", row["csrf"])

    def require(*roles: str):
        def dep(request: Request, p: Principal = Depends(principal)) -> Principal:
            if p.role not in roles:
                audit.record(db, actor=p.username, role=p.role, action="access_denied", outcome="denied",
                             target=f"{request.method} {request.url.path}", ip=_ip(request))
                raise ApiError(403, "FORBIDDEN", "Not permitted.")
            return p
        return dep

    ANY = require("admin", "analyst", "viewer")
    OPS = require("admin", "analyst")
    ADMIN = require("admin")

    def confirm_or_428(flag: bool):
        if not flag:
            raise ApiError(428, "CONFIRMATION_REQUIRED", "This action requires explicit confirmation.")

    @app.post("/api/auth/login")
    def login(body: LoginIn, request: Request, response: Response):
        ip = _ip(request)
        uname = body.username.strip().lower()
        limiter.hit(f"login-ip:{ip}", 20, 60)
        limiter.hit(f"login-user:{uname}", 8, 300)
        row = db.one("SELECT * FROM users WHERE username = ?", (uname,))
        if row is None:
            verify_password(body.password, DUMMY_HASH)
            audit.record(db, actor=uname[:64], role=None, action="login", outcome="failure", ip=ip,
                         details={"reason": "unknown user"})
            raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or password.")
        locked = row["locked_until"] and parse_iso(row["locked_until"]) > now()
        if locked or not row["active"]:
            audit.record(db, actor=row["username"], role=row["role"], action="login", outcome="failure", ip=ip,
                         details={"reason": "locked" if locked else "disabled"})
            raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or password.")
        if not verify_password(body.password, row["pw_hash"]):
            fails = row["failed_logins"] + 1
            lock = plus(minutes=LOCK_MINUTES) if fails >= LOCK_AFTER else None
            with db.tx() as c:
                c.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                          (0 if lock else fails, lock, row["id"]))
            audit.record(db, actor=row["username"], role=row["role"], action="login", outcome="failure", ip=ip,
                         details={"reason": "bad password", "failed_count": fails, "locked": bool(lock)})
            raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or password.")
        sid, csrf = new_token(), new_token()
        with db.tx() as c:
            c.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (row["id"],))
            c.execute("DELETE FROM sessions WHERE expires_at < ?", (iso(),))
            c.execute("INSERT INTO sessions(id_hash, user_id, csrf, created_at, last_seen, expires_at) "
                      "VALUES (?,?,?,?,?,?)", (token_hash(sid), row["id"], csrf, iso(), iso(), plus(hours=ABSOLUTE_HOURS)))
        response.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="strict", secure=cookie_secure,
                            max_age=ABSOLUTE_HOURS * 3600, path="/")
        audit.record(db, actor=row["username"], role=row["role"], action="login", ip=ip)
        return {"user": {"id": row["id"], "username": row["username"], "role": row["role"]}, "csrf": csrf}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response, p: Principal = Depends(principal)):
        sid = request.cookies.get(SESSION_COOKIE)
        if sid:
            with db.tx() as c:
                c.execute("DELETE FROM sessions WHERE id_hash = ?", (token_hash(sid),))
        response.delete_cookie(SESSION_COOKIE, path="/")
        audit.record(db, actor=p.username, role=p.role, action="logout", ip=_ip(request))
        return {"ok": True}

    @app.get("/api/auth/me")
    def me(p: Principal = Depends(principal)):
        return {"user": {"id": p.user_id, "username": p.username, "role": p.role}, "csrf": p.csrf, "via": p.via}

    @app.post("/api/auth/password")
    def change_password(body: PasswordIn, request: Request, p: Principal = Depends(principal)):
        limiter.hit(f"pw:{p.user_id}", 5, 300)
        row = db.one("SELECT pw_hash FROM users WHERE id = ?", (p.user_id,))
        if not verify_password(body.current_password, row["pw_hash"]):
            audit.record(db, actor=p.username, role=p.role, action="password_change", outcome="failure", ip=_ip(request))
            raise ApiError(401, "INVALID_CREDENTIALS", "Current password is incorrect.")
        password_policy(body.new_password)
        with db.tx() as c:
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(body.new_password), p.user_id))
            c.execute("DELETE FROM sessions WHERE user_id=? AND csrf != ?", (p.user_id, p.csrf or ""))
        audit.record(db, actor=p.username, role=p.role, action="password_change", ip=_ip(request))
        return {"ok": True}

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "engine": ENGINE_VERSION, "ruleset": RULESET_VERSION}

    @app.get("/api/rules")
    def rules(p: Principal = Depends(ANY)):
        return {"ruleset_version": RULESET_VERSION, "rules": rule_catalog()}

    def _after_scan(p: Principal, request: Request, out: dict, source: str, target: str):
        audit.record(db, actor=p.username, role=p.role, action="scan_submit", target=out["scan_id"], ip=_ip(request),
                     details={"source": source, "target": target[:200], "active": out["summary"]["active"]})
        audit.record(db, actor="engine", role=None, action="decision", target=out["scan_id"],
                     outcome=out["decision"].lower(), details={"reason": out["decision_reason"],
                                                                "new_incidents": out["new_incidents"],
                                                                "recurrences": out["recurrences"]})

    @app.post("/api/scans/upload")
    async def scan_upload(request: Request, file: UploadFile = File(...), p: Principal = Depends(OPS)):
        limiter.hit(f"scan:{p.user_id}", 30, 60)
        data = await file.read(services.MAX_UPLOAD + 1)
        try:
            out = services.scan_upload(db, p.user_id, file.filename or "upload.txt", data)
        except ApiError as exc:
            audit.record(db, actor=p.username, role=p.role, action="scan_submit", outcome="rejected",
                         ip=_ip(request), details={"code": exc.code, "filename": services.sanitize_filename(file.filename or "")})
            raise
        _after_scan(p, request, out, "upload", file.filename or "")
        return out

    @app.post("/api/scans/text")
    def scan_text_route(body: TextScanIn, request: Request, p: Principal = Depends(OPS)):
        limiter.hit(f"scan:{p.user_id}", 30, 60)
        try:
            out = services.scan_upload(db, p.user_id, body.filename, body.content.encode("utf-8"))
        except ApiError as exc:
            audit.record(db, actor=p.username, role=p.role, action="scan_submit", outcome="rejected",
                         ip=_ip(request), details={"code": exc.code})
            raise
        _after_scan(p, request, out, "paste", body.filename)
        return out

    @app.post("/api/ingest")
    async def ingest(request: Request, p: Principal = Depends(OPS)):
        limiter.hit(f"ingest:{p.user_id}", 60, 60)
        try:
            payload = json.loads(await request.body())
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "MALFORMED_JSON", "Body must be valid JSON.") from None
        try:
            res = services.validate_ingest(payload)
            ver, cfg = services.effective_config(db)
            source = "hook" if res.mode == "staged" else "cli"
            out = services.store_scan(db, res, source=source, user_id=p.user_id, config_version=ver, config=cfg)
        except ApiError as exc:
            audit.record(db, actor=p.username, role=p.role, action="scan_submit", outcome="rejected",
                         ip=_ip(request), details={"code": exc.code, "source": "cli"})
            raise
        _after_scan(p, request, out, source, res.target)
        return out

    @app.get("/api/scans")
    def list_scans(p: Principal = Depends(ANY), decision: str | None = Query(None, pattern="^(PASS|WARN|BLOCK)$"),
                   source: str | None = Query(None, pattern="^(upload|cli|hook)$"),
                   limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
        sql = ("SELECT s.id, s.source, s.mode, s.target, s.decision, s.decision_reason, s.active_count, "
               "s.suppressed_count, s.duration_ms, s.config_version, s.created_at, u.username submitted_by "
               "FROM scans s JOIN users u ON u.id = s.submitted_by WHERE 1=1")
        params: list = []
        if decision:
            sql += " AND s.decision = ?"; params.append(decision)
        if source:
            sql += " AND s.source = ?"; params.append(source)
        sql += " ORDER BY s.created_at DESC, s.rowid DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        rows = [dict(r) for r in db.all(sql, tuple(params))]
        if p.role == "viewer":
            for r in rows:
                r["target"] = _basename(r["target"])
                r.pop("submitted_by", None)
        return {"items": rows}

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str, p: Principal = Depends(ANY)):
        s = db.one("SELECT s.*, u.username submitted_by_name FROM scans s JOIN users u ON u.id = s.submitted_by "
                   "WHERE s.id = ?", (scan_id,))
        if s is None:
            raise ApiError(404, "NOT_FOUND", "Scan not found.")
        scan = dict(s)
        scan["thresholds"] = json.loads(scan.pop("thresholds_json"))
        findings = [_finding_out(dict(r), p.role) for r in
                    db.all("SELECT * FROM findings WHERE scan_id = ? ORDER BY suppressed, severity, file, line", (scan_id,))]
        if p.role == "viewer":
            scan["target"] = _basename(scan["target"])
            for k in ("submitted_by", "submitted_by_name", "client_scan_id"):
                scan.pop(k, None)
        return {"scan": scan, "findings": findings}

    @app.get("/api/incidents")
    def list_incidents(p: Principal = Depends(ANY), status: str | None = Query(None, max_length=20),
                       severity: str | None = Query(None, pattern="^(low|medium|high|critical)$"),
                       rule: str | None = Query(None, max_length=10), q: str | None = Query(None, max_length=100),
                       limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        sql = ("SELECT i.*, (SELECT file FROM findings f WHERE f.incident_id = i.id ORDER BY created_at DESC LIMIT 1) "
               "last_file FROM incidents i WHERE 1=1")
        params: list = []
        if status:
            sql += " AND i.status = ?"; params.append(status)
        if severity:
            sql += " AND i.severity = ?"; params.append(severity)
        if rule:
            sql += " AND i.rule_id = ?"; params.append(rule)
        if q:
            sql += (" AND (i.rule_name LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM findings f WHERE f.incident_id = i.id "
                    "AND f.file LIKE ? ESCAPE '\\'))")
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            params += [like, like]
        sql += (" ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
                "i.last_seen DESC LIMIT ? OFFSET ?")
        params += [limit, offset]
        items = [dict(r) for r in db.all(sql, tuple(params))]
        if p.role == "viewer":
            for it in items:
                it.pop("fingerprint", None)
                it["last_file"] = _basename(it.get("last_file") or "")
        return {"items": items}

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str, p: Principal = Depends(ANY)):
        inc = db.one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        if inc is None:
            raise ApiError(404, "NOT_FOUND", "Incident not found.")
        events = [dict(r) for r in db.all("SELECT actor, from_status, to_status, note, at FROM incident_events "
                                          "WHERE incident_id = ? ORDER BY at, rowid", (incident_id,))]
        occ = [_finding_out(dict(r), p.role) for r in db.all(
            "SELECT * FROM findings WHERE incident_id = ? ORDER BY created_at DESC LIMIT 100", (incident_id,))]
        out = dict(inc)
        if p.role == "viewer":
            out.pop("fingerprint", None)
        return {"incident": out, "events": events, "occurrences": occ,
                "allowed_transitions": sorted(services.TRANSITIONS.get(inc["status"], set()))}

    @app.post("/api/incidents/{incident_id}/transition")
    def transition(incident_id: str, body: TransitionIn, request: Request, p: Principal = Depends(OPS)):
        try:
            out = services.transition_incident(db, incident_id=incident_id, to=body.to, actor_id=p.user_id,
                                               actor_name=p.username, role=p.role, note=body.note,
                                               confirm=body.confirm, allowlist_fp=body.allowlist)
        except ApiError as exc:
            if exc.status == 403:
                audit.record(db, actor=p.username, role=p.role, action="access_denied", outcome="denied",
                             target=f"incident {incident_id} -> {body.to}", ip=_ip(request))
            raise
        audit.record(db, actor=p.username, role=p.role, action="incident_transition", target=incident_id,
                     ip=_ip(request), details={"from": out["from"], "to": out["to"], "note": body.note[:200]})
        if out["allowlist_id"]:
            audit.record(db, actor=p.username, role=p.role, action="allowlist_add", target=out["allowlist_id"],
                         ip=_ip(request), details={"type": "fingerprint", "via": "false_positive"})
        return out

    @app.post("/api/bypass")
    def bypass_request(body: BypassIn, request: Request, p: Principal = Depends(OPS)):
        limiter.hit(f"bypass-req:{p.user_id}", 10, 600)
        bid = services.request_bypass(db, p.user_id, body.incident_ids, body.justification)
        audit.record(db, actor=p.username, role=p.role, action="bypass_request", target=bid, ip=_ip(request),
                     details={"incidents": len(body.incident_ids)})
        return {"bypass_id": bid, "status": "pending"}

    @app.get("/api/bypass")
    def bypass_list(p: Principal = Depends(OPS)):
        sql = ("SELECT b.id, b.status, b.justification, b.fingerprints_json, b.created_at, b.decided_at, b.decision_note, "
               "b.expires_at, b.redeemed_at, u.username requested_by, d.username decided_by FROM bypass_requests b "
               "JOIN users u ON u.id = b.requested_by LEFT JOIN users d ON d.id = b.decided_by")
        rows = db.all(sql + (" ORDER BY b.created_at DESC" if p.role == "admin" else
                             " WHERE b.requested_by = ? ORDER BY b.created_at DESC"),
                      () if p.role == "admin" else (p.user_id,))
        items = []
        for r in rows:
            d = dict(r)
            d["fingerprints"] = json.loads(d.pop("fingerprints_json"))
            items.append(d)
        return {"items": items}

    @app.post("/api/bypass/{bypass_id}/decide")
    def bypass_decide(bypass_id: str, body: BypassDecisionIn, request: Request, p: Principal = Depends(ADMIN)):
        confirm_or_428(body.confirm)
        try:
            out = services.decide_bypass(db, bypass_id=bypass_id, admin_id=p.user_id, approve=body.approve,
                                         note=body.note, hours=body.hours)
        except ApiError as exc:
            if exc.status == 403:
                audit.record(db, actor=p.username, role=p.role, action="bypass_decide", outcome="denied",
                             target=bypass_id, ip=_ip(request), details={"reason": exc.code})
            raise
        audit.record(db, actor=p.username, role=p.role, action="bypass_decide", target=bypass_id, ip=_ip(request),
                     details={"status": out["status"], "hours": body.hours})
        return out

    @app.post("/api/bypass/redeem")
    def bypass_redeem(body: RedeemIn, request: Request, p: Principal = Depends(OPS)):
        limiter.hit(f"redeem:{p.user_id}", 10, 600)
        out = services.redeem_bypass(db, user_id=p.user_id, code=body.code, fingerprints=body.fingerprints,
                                     scan_id=body.scan_id)
        if not out:
            audit.record(db, actor=p.username, role=p.role, action="bypass_redeem", outcome="denied", ip=_ip(request),
                         details={"fingerprint_count": len(body.fingerprints)})
            raise ApiError(403, "BYPASS_DENIED", "Bypass not authorized.")
        audit.record(db, actor=p.username, role=p.role, action="bypass_redeem", target=out["bypass_id"],
                     ip=_ip(request), details={"fingerprint_count": len(body.fingerprints)})
        return out

    @app.get("/api/config")
    def get_config(p: Principal = Depends(OPS)):
        ver, cfg = services.current_config(db)
        return {"version": ver, "config": cfg}

    @app.get("/api/config/effective")
    def get_effective(p: Principal = Depends(OPS)):
        ver, cfg = services.effective_config(db)
        d = cfg.to_dict()
        return {"version": ver, "config": {k: d[k] for k in (*services.TUNABLE, "allowlist")}}

    @app.put("/api/config")
    def put_config(body: ConfigIn, request: Request, p: Principal = Depends(ADMIN)):
        confirm_or_428(body.confirm)
        limiter.hit(f"cfg:{p.user_id}", 20, 300)
        ver, before, after = services.update_config(db, p.username, body.changes, body.note)
        diff = {k: {"from": before.get(k), "to": after.get(k)} for k in after if before.get(k) != after.get(k)}
        audit.record(db, actor=p.username, role=p.role, action="config_change", target=f"config v{ver}",
                     ip=_ip(request), details={"changes": diff, "note": body.note})
        return {"version": ver, "config": after, "diff": diff}

    @app.get("/api/config/history")
    def config_history(p: Principal = Depends(ADMIN)):
        rows = db.all("SELECT version, config_json, changed_by, changed_at, note FROM config_versions "
                      "ORDER BY version DESC LIMIT 100")
        return {"items": [{**dict(r), "config": json.loads(r["config_json"])} for r in rows]}

    @app.get("/api/allowlist")
    def get_allowlist(p: Principal = Depends(OPS)):
        return {"items": [dict(r) for r in db.all("SELECT * FROM allowlist ORDER BY active DESC, created_at DESC")]}

    @app.post("/api/allowlist")
    def post_allowlist(body: AllowIn, request: Request, p: Principal = Depends(ADMIN)):
        confirm_or_428(body.confirm)
        entry = {k: v for k, v in body.model_dump().items() if k != "confirm" and v is not None}
        aid = services.add_allowlist(db, p.username, entry)
        audit.record(db, actor=p.username, role=p.role, action="allowlist_add", target=aid, ip=_ip(request),
                     details={"type": body.type, "value": body.value if body.type != "fingerprint" else body.value,
                              "rule": body.rule, "reason": body.reason})
        return {"id": aid}

    @app.post("/api/allowlist/{entry_id}/deactivate")
    def deactivate_allowlist(entry_id: str, body: ConfirmIn, request: Request, p: Principal = Depends(ADMIN)):
        confirm_or_428(body.confirm)
        with db.tx() as c:
            n = c.execute("UPDATE allowlist SET active = 0 WHERE id = ? AND active = 1", (entry_id,)).rowcount
        if not n:
            raise ApiError(404, "NOT_FOUND", "Active allowlist entry not found.")
        audit.record(db, actor=p.username, role=p.role, action="allowlist_remove", target=entry_id, ip=_ip(request))
        return {"ok": True}

    @app.get("/api/users")
    def users(p: Principal = Depends(ADMIN)):
        return {"items": [dict(r) for r in db.all(
            "SELECT id, username, role, active, failed_logins, locked_until, created_at FROM users ORDER BY created_at")]}

    @app.post("/api/users")
    def create_user(body: UserIn, request: Request, p: Principal = Depends(ADMIN)):
        confirm_or_428(body.confirm)
        password_policy(body.password)
        if db.one("SELECT 1 FROM users WHERE username = ?", (body.username.lower(),)):
            raise ApiError(409, "USERNAME_TAKEN", "That username is already in use.")
        user_id = create_user_record(db, body.username, body.password, body.role)
        audit.record(db, actor=p.username, role=p.role, action="user_create", target=body.username.lower(),
                     ip=_ip(request), details={"role": body.role})
        return {"id": user_id}

    @app.post("/api/users/{user_id}/disable")
    def disable_user(user_id: str, body: ConfirmIn, request: Request, p: Principal = Depends(ADMIN)):
        confirm_or_428(body.confirm)
        if user_id == p.user_id:
            raise ApiError(409, "SELF_DISABLE", "You cannot disable your own account.")
        with db.tx() as c:
            n = c.execute("UPDATE users SET active = 0 WHERE id = ?", (user_id,)).rowcount
            c.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            c.execute("UPDATE api_tokens SET revoked = 1 WHERE user_id = ?", (user_id,))
        if not n:
            raise ApiError(404, "NOT_FOUND", "User not found.")
        audit.record(db, actor=p.username, role=p.role, action="user_disable", target=user_id, ip=_ip(request))
        return {"ok": True}

    @app.get("/api/tokens")
    def list_tokens(p: Principal = Depends(OPS)):
        sql = ("SELECT t.id, t.label, t.created_at, t.last_used, t.revoked, u.username FROM api_tokens t "
               "JOIN users u ON u.id = t.user_id")
        rows = db.all(sql + " ORDER BY t.created_at DESC") if p.role == "admin" else \
            db.all(sql + " WHERE t.user_id = ? ORDER BY t.created_at DESC", (p.user_id,))
        return {"items": [dict(r) for r in rows]}

    @app.post("/api/tokens")
    def create_token(body: TokenIn, request: Request, p: Principal = Depends(OPS)):
        if p.via != "session":
            raise ApiError(403, "FORBIDDEN", "Not permitted.")
        limiter.hit(f"token:{p.user_id}", 10, 600)
        tok, tid = issue_token(db, p.user_id, body.label)
        audit.record(db, actor=p.username, role=p.role, action="token_create", target=tid, ip=_ip(request),
                     details={"label": body.label})
        return {"id": tid, "token": tok, "note": "Copy this token now; it is stored hashed and cannot be shown again."}

    @app.post("/api/tokens/{token_id}/revoke")
    def revoke_token(token_id: str, request: Request, p: Principal = Depends(OPS)):
        row = db.one("SELECT user_id FROM api_tokens WHERE id = ?", (token_id,))
        if row is None or (p.role != "admin" and row["user_id"] != p.user_id):
            raise ApiError(404, "NOT_FOUND", "Token not found.")
        with db.tx() as c:
            c.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ?", (token_id,))
        audit.record(db, actor=p.username, role=p.role, action="token_revoke", target=token_id, ip=_ip(request))
        return {"ok": True}

    @app.get("/api/trends")
    def get_trends(p: Principal = Depends(ANY), days: int = Query(30, ge=1, le=365)):
        return services.trends(db, days)

    @app.get("/api/reports/export")
    def export(request: Request, p: Principal = Depends(OPS), format: str = Query("json", pattern="^(json|csv)$"),
               days: int = Query(30, ge=1, le=365)):
        limiter.hit(f"export:{p.user_id}", 10, 60)
        raw, ctype, name = services.export_report(db, format, days, p.username)
        audit.record(db, actor=p.username, role=p.role, action="export", target=name, ip=_ip(request),
                     details={"format": format, "days": days, "bytes": len(raw)})
        return Response(raw, media_type=ctype, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/audit")
    def get_audit(p: Principal = Depends(ADMIN), action: str | None = Query(None, max_length=40),
                  actor: str | None = Query(None, max_length=64), outcome: str | None = Query(None, max_length=20),
                  limit: int = Query(200, ge=1, le=1000), before: int | None = Query(None, ge=1)):
        sql, params = "SELECT * FROM audit WHERE 1=1", []
        for col, val in (("action", action), ("actor", actor), ("outcome", outcome)):
            if val:
                sql += f" AND {col} = ?"; params.append(val)
        if before:
            sql += " AND seq < ?"; params.append(before)
        sql += " ORDER BY seq DESC LIMIT ?"; params.append(limit)
        rows = []
        for r in db.all(sql, tuple(params)):
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json"))
            rows.append(d)
        return {"items": rows}

    @app.get("/api/audit/verify")
    def verify_audit(request: Request, p: Principal = Depends(ADMIN)):
        res = audit.verify_chain(db)
        audit.record(db, actor=p.username, role=p.role, action="audit_verify", ip=_ip(request),
                     outcome="success" if res["valid"] else "failure", details={"events": res["events"]})
        return res

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(WEB_DIR / "index.html")

    return app


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status,
                        headers={"Cache-Control": "no-store"})


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _basename(path: str) -> str:
    return (path or "").replace("\\", "/").rstrip("/").split("/")[-1]


def _finding_out(r: dict, role: str) -> dict:
    r["reasons"] = json.loads(r.pop("reasons_json"))
    r["suppressed"] = bool(r["suppressed"])
    if role == "viewer":
        for k in ("snippet", "fingerprint", "commit_sha"):
            r.pop(k, None)
        r["file"] = _basename(r["file"])
    return r


def create_user_record(db: Database, username: str, password: str, role: str) -> str:
    user_id = services.uid()
    with db.tx() as c:
        c.execute("INSERT INTO users(id, username, pw_hash, role, created_at) VALUES (?,?,?,?,?)",
                  (user_id, username.lower(), hash_password(password), role, iso()))
    return user_id


def issue_token(db: Database, user_id: str, label: str) -> tuple[str, str]:
    tok = new_token("sst_")
    tid = services.uid()
    with db.tx() as c:
        c.execute("INSERT INTO api_tokens(id, user_id, token_hash, label, created_at) VALUES (?,?,?,?,?)",
                  (tid, user_id, token_hash(tok), label, iso()))
    return tok, tid
