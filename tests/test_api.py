"""API tests: T4 redaction end-to-end, T5 bypass authorization, T-final robustness, RBAC, CSRF, audit."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from fixtures.fakes import fake_keys, seeded_positive_lines
from secretssafe.engine import ScanConfig, scan_content
from secretssafe.server import audit
from secretssafe.server.app import create_app

LEAKY = "\n".join(l for _, l in seeded_positive_lines())
ALL_SECRETS = [v for v in fake_keys().values() if len(v) >= 12 and not v.startswith("-----")]


def _scan(client, content=LEAKY, name="settings.py"):
    r = client.post("/api/scans/text", json={"filename": name, "content": content})
    assert r.status_code == 200, r.text
    return r.json()


def _dump_db(path):
    con = sqlite3.connect(path)
    out = []
    for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
        for row in con.execute(f"SELECT * FROM {t}"):
            out.append(" ".join(str(x) for x in row))
    con.close()
    return "\n".join(out)


def test_T4_no_raw_secret_in_db_api_export_or_audit(app, login):
    a = login("analyst")
    out = _scan(a)
    assert out["decision"] == "BLOCK"
    surfaces = [
        a.get(f"/api/scans/{out['scan_id']}").text,
        a.get("/api/incidents").text,
        a.get("/api/reports/export?format=json").text,
        a.get("/api/reports/export?format=csv").text,
        login("admin").get("/api/audit").text,
        _dump_db(app.state.db_path),
    ]
    blob = "\n".join(surfaces)
    for s in ALL_SECRETS:
        assert s not in blob, f"raw secret leaked: {s[:4]}…"
    assert "********" in surfaces[0]


def test_T4_viewer_sees_restricted_view(app, login):
    _scan(login("analyst"))
    v = login("viewer")
    inc = v.get("/api/incidents").json()["items"][0]
    assert "fingerprint" not in inc
    scan_id = v.get("/api/scans").json()["items"][0]["id"]
    f = v.get(f"/api/scans/{scan_id}").json()["findings"][0]
    assert "snippet" not in f and "fingerprint" not in f
    assert v.get("/api/reports/export").status_code == 403


def test_T4_ingest_rejects_unredacted_value(app, token):
    tok = token("analyst")
    res = scan_content(LEAKY, "x.py", ScanConfig()).to_dict()
    res["findings"][0]["redacted"] = fake_keys()["aws_access_key_id"]
    r = TestClient(app).post("/api/ingest", json=res, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "UNREDACTED_VALUE"


def test_T4_ingest_withholds_unredacted_snippet(app, token, login):
    tok = token("analyst")
    res = scan_content(LEAKY, "x.py", ScanConfig()).to_dict()
    res["findings"][0]["snippet"] = 'AWS = "' + fake_keys()["aws_access_key_id"] + '"'
    r = TestClient(app).post("/api/ingest", json=res, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = login("analyst").get(f"/api/scans/{r.json()['scan_id']}").text
    assert fake_keys()["aws_access_key_id"] not in body and "snippet withheld" in body


def test_audit_scrubs_secret_in_free_text(app):
    audit.record(app.state.db, actor="x", role=None, action="test",
                 details={"note": "oops " + fake_keys()["github_token"], "password": "hunter2hunter2"})
    row = app.state.db.one("SELECT details_json FROM audit ORDER BY seq DESC LIMIT 1")["details_json"]
    assert fake_keys()["github_token"] not in row and "hunter2" not in row


def _bypass_setup(login):
    a = login("analyst")
    _scan(a)
    inc = a.get("/api/incidents?rule=SS001").json()["items"][0]
    r = a.post("/api/bypass", json={"incident_ids": [inc["id"]], "justification": "fixture key for CI pipeline demo"})
    assert r.status_code == 200
    return a, inc, r.json()["bypass_id"]


def test_T5_viewer_cannot_request_and_analyst_cannot_approve(app, login):
    a, inc, bid = _bypass_setup(login)
    v = login("viewer")
    assert v.post("/api/bypass", json={"incident_ids": [inc["id"]], "justification": "x" * 30}).status_code == 403
    assert a.post(f"/api/bypass/{bid}/decide", json={"approve": True, "confirm": True}).status_code == 403
    denied = app.state.db.all("SELECT * FROM audit WHERE action='access_denied'")
    assert len(denied) >= 2, "unauthorized attempts are logged"


def test_T5_self_approval_blocked(app, login):
    adm = login("admin")
    _scan(adm)
    inc = adm.get("/api/incidents").json()["items"][0]
    bid = adm.post("/api/bypass", json={"incident_ids": [inc["id"]], "justification": "admin wants to skip the check"}).json()["bypass_id"]
    r = adm.post(f"/api/bypass/{bid}/decide", json={"approve": True, "confirm": True})
    assert r.status_code == 403 and r.json()["error"]["code"] == "SELF_APPROVAL"


def test_T5_approval_needs_confirmation_and_code_is_one_time_and_scoped(app, login, token):
    a, inc, bid = _bypass_setup(login)
    adm = login("admin")
    assert adm.post(f"/api/bypass/{bid}/decide", json={"approve": True}).status_code == 428
    code = adm.post(f"/api/bypass/{bid}/decide", json={"approve": True, "confirm": True, "hours": 1}).json()["code"]
    assert code.startswith("BP-")
    c = TestClient(app)
    tok = token("analyst")
    other = token("admin2")
    h = {"Authorization": f"Bearer {tok}"}
    assert c.post("/api/bypass/redeem", json={"code": code, "fingerprints": ["0" * 24]}, headers=h).status_code == 403
    assert c.post("/api/bypass/redeem", json={"code": code, "fingerprints": [inc["fingerprint"]]},
                  headers={"Authorization": f"Bearer {other}"}).status_code == 403
    r = c.post("/api/bypass/redeem", json={"code": code, "fingerprints": [inc["fingerprint"]]}, headers=h)
    assert r.status_code == 200 and r.json()["ok"]
    r2 = c.post("/api/bypass/redeem", json={"code": code, "fingerprints": [inc["fingerprint"]]}, headers=h)
    assert r2.status_code == 403 and r2.json()["error"]["message"] == "Bypass not authorized."
    assert app.state.db.one("SELECT COUNT(*) n FROM audit WHERE action='bypass_redeem' AND outcome='denied'")["n"] == 3


def test_T5_expired_code_rejected(app, login, token):
    a, inc, bid = _bypass_setup(login)
    code = login("admin").post(f"/api/bypass/{bid}/decide", json={"approve": True, "confirm": True}).json()["code"]
    with app.state.db.tx() as c:
        c.execute("UPDATE bypass_requests SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (bid,))
    r = TestClient(app).post("/api/bypass/redeem", json={"code": code, "fingerprints": [inc["fingerprint"]]},
                             headers={"Authorization": f"Bearer {token('analyst')}"})
    assert r.status_code == 403


def test_incident_workflow_and_recurrence(app, login):
    a = login("analyst")
    _scan(a)
    inc = a.get("/api/incidents?rule=SS003").json()["items"][0]
    url = f"/api/incidents/{inc['id']}/transition"
    assert a.post(url, json={"to": "resolved", "confirm": True}).json()["error"]["code"] == "INVALID_TRANSITION"
    assert a.post(url, json={"to": "rotated", "note": "rotated at GitHub"}).status_code == 428
    assert a.post(url, json={"to": "rotated", "note": "rotated at GitHub", "confirm": True}).status_code == 200
    assert a.post(url, json={"to": "resolved", "confirm": True}).status_code == 200
    out = _scan(a)
    assert out["recurrences"] >= 1
    i2 = a.get(f"/api/incidents/{inc['id']}").json()
    assert i2["incident"]["status"] == "reopened" and i2["incident"]["recurrences"] == 1
    assert [e["to_status"] for e in i2["events"]][-1] == "reopened"
    t = a.get("/api/trends").json()
    assert t["recurrences"] >= 1 and t["recurrence_rate"] > 0


def test_false_positive_admin_only_and_allowlists(app, login):
    a = login("analyst")
    _scan(a, 'session_signing = "' + fake_keys()["generic_secret"] + '"')
    inc = a.get("/api/incidents").json()["items"][0]
    url = f"/api/incidents/{inc['id']}/transition"
    assert a.post(url, json={"to": "false_positive", "note": "test value", "confirm": True}).status_code == 403
    adm = login("admin")
    r = adm.post(url, json={"to": "false_positive", "note": "known test value", "confirm": True, "allowlist": True})
    assert r.status_code == 200 and r.json()["allowlist_id"]
    out = _scan(a, 'session_signing = "' + fake_keys()["generic_secret"] + '"')
    assert out["decision"] == "PASS" and out["summary"]["suppressed"] == 1


def test_config_change_is_versioned_audited_and_applied(app, login):
    a, adm = login("analyst"), login("admin")
    line = 'session_signing = "' + fake_keys()["generic_secret"] + '"'
    first = _scan(a, line)
    assert first["decision"] == "BLOCK"
    assert a.put("/api/config", json={"changes": {"block_severity": "critical"}, "note": "x" * 5, "confirm": True}).status_code == 403
    assert adm.put("/api/config", json={"changes": {"entropy_threshold": 99}, "note": "bad", "confirm": True}).status_code == 422
    r = adm.put("/api/config", json={"changes": {"block_severity": "critical"}, "note": "only block criticals", "confirm": True})
    assert r.status_code == 200 and r.json()["version"] == 2
    second = _scan(a, line)
    assert second["decision"] == "WARN"
    scans = {s["id"]: s for s in a.get("/api/scans").json()["items"]}
    assert scans[first["scan_id"]]["config_version"] == 1 and scans[second["scan_id"]]["config_version"] == 2
    ev = adm.get("/api/audit?action=config_change").json()["items"][0]
    assert ev["details"]["changes"]["block_severity"] == {"from": "high", "to": "critical"}


def test_client_side_allowlist_not_trusted(app, token):
    k = fake_keys()
    cfg = ScanConfig(allowlist=[{"type": "path", "value": "**", "reason": "dev hid everything"}])
    res = scan_content(f'K = "{k["github_token"]}"', "a.py", cfg)
    assert res.decision == "PASS"
    r = TestClient(app).post("/api/ingest", json=res.to_dict(), headers={"Authorization": f"Bearer {token('analyst')}"})
    assert r.status_code == 200 and r.json()["decision"] == "BLOCK"


def test_unauthenticated_and_csrf(app, login):
    c = TestClient(app)
    assert c.get("/api/incidents").json()["error"]["code"] == "UNAUTHENTICATED"
    a = login("analyst")
    r = a.c.post("/api/scans/text", json={"filename": "a.py", "content": "x=1"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "CSRF_FAILED"
    assert c.get("/api/incidents", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_login_lockout_and_generic_errors(app):
    c = TestClient(app)
    msgs = set()
    for _ in range(5):
        msgs.add(c.post("/api/auth/login", json={"username": "analyst", "password": "wrong"}).json()["error"]["message"])
    msgs.add(c.post("/api/auth/login", json={"username": "ghost", "password": "wrong"}).json()["error"]["message"])
    assert msgs == {"Invalid username or password."}, "no user enumeration"
    r = c.post("/api/auth/login", json={"username": "analyst", "password": "AnalystPass123"})
    assert r.status_code == 401, "account locked after 5 failures, even with the right password"


def test_session_idle_expiry(app, login):
    a = login("analyst")
    with app.state.db.tx() as c:
        c.execute("UPDATE sessions SET last_seen='2000-01-01T00:00:00+00:00'")
    r = a.get("/api/incidents")
    assert r.status_code == 401 and r.json()["error"]["code"] == "SESSION_EXPIRED"


def test_security_headers(app):
    r = TestClient(app).get("/api/health")
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'self'" in r.headers["content-security-policy"]


def test_rate_limit_on_scans(app, login):
    a = login("analyst")
    codes = [a.post("/api/scans/text", json={"filename": "a.py", "content": "x=1"}).status_code for _ in range(32)]
    assert 429 in codes


@pytest.mark.parametrize("fn,content,code", [
    ("evil.exe", "x=1", "UNSUPPORTED_FILE_TYPE"),
    ("a.py", "\x00\x01binary", "BINARY_CONTENT"),
])
def test_Tfinal_rejects_bad_uploads(app, login, fn, content, code):
    r = login("analyst").post("/api/scans/text", json={"filename": fn, "content": content})
    assert r.json()["error"]["code"] == code


def test_Tfinal_oversized_and_malformed(app, login, token):
    a = login("analyst")
    r = a.post("/api/scans/upload", files={"file": ("big.txt", b"a" * (600 * 1024), "text/plain")})
    assert r.status_code == 413
    c = TestClient(app)
    h = {"Authorization": f"Bearer {token('analyst')}"}
    assert c.post("/api/ingest", content=b"{not json", headers=h).json()["error"]["code"] == "MALFORMED_JSON"
    assert c.post("/api/ingest", json={"mode": "path"}, headers=h).json()["error"]["code"] == "VALIDATION_ERROR"
    huge = c.post("/api/ingest", content=b"x" * (3 * 1024 * 1024), headers=h)
    assert huge.status_code == 413
    r = a.post("/api/scans/text", json={"filename": "a.py"})
    assert r.status_code == 422 and "Traceback" not in r.text


def test_Tfinal_path_traversal_filename_sanitized(app, login):
    out = _scan(login("analyst"), "x = 1", "../../etc/passwd.txt")
    scan = login("analyst").get(f"/api/scans/{out['scan_id']}").json()["scan"]
    assert scan["target"] == "passwd.txt"


def test_Tfinal_sql_injection_in_filters_is_inert(app, login):
    a = login("analyst")
    _scan(a)
    r = a.get("/api/incidents", params={"q": "' OR 1=1 --"})
    assert r.status_code == 200 and r.json()["items"] == []
    assert a.get("/api/incidents", params={"severity": "high' OR '1'='1"}).status_code == 422


def test_Tfinal_repeated_submission_is_idempotent(app, token):
    res = scan_content(LEAKY, "x.py", ScanConfig()).to_dict()
    c, h = TestClient(app), {"Authorization": f"Bearer {token('analyst')}"}
    assert c.post("/api/ingest", json=res, headers=h).status_code == 200
    r = c.post("/api/ingest", json=res, headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "DUPLICATE_SUBMISSION"
    assert app.state.db.one("SELECT COUNT(*) n FROM scans")["n"] == 1


def test_Tfinal_safe_failure_no_stack_trace(app):
    c = TestClient(app, raise_server_exceptions=False)
    csrf = c.post("/api/auth/login", json={"username": "analyst", "password": "AnalystPass123"}).json()["csrf"]
    app.state.db.conn.execute("DROP TABLE incident_events")
    r = c.post("/api/scans/text", json={"filename": "a.py", "content": LEAKY}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 500
    body = r.json()
    assert body["error"]["code"] == "INTERNAL_ERROR" and "Reference" in body["error"]["message"]
    assert "Traceback" not in r.text and "sqlite" not in r.text.lower()
    assert app.state.db.one("SELECT COUNT(*) n FROM scans")["n"] == 0, "transaction rolled back"


def test_Tfinal_recovery_after_restart(app, login):
    a = login("analyst")
    out = _scan(a)
    path = app.state.db_path
    app.state.db.close()
    app2 = create_app(path)
    c = TestClient(app2)
    r = c.post("/api/auth/login", json={"username": "analyst", "password": "AnalystPass123"})
    assert r.status_code == 200
    assert c.get(f"/api/scans/{out['scan_id']}").json()["scan"]["decision"] == "BLOCK"
    assert audit.verify_chain(app2.state.db)["valid"]


def test_audit_is_append_only_and_chain_detects_tamper(app, login):
    login("admin")
    db = app.state.db
    with pytest.raises(sqlite3.DatabaseError):
        db.conn.execute("UPDATE audit SET actor='mallory'")
    with pytest.raises(sqlite3.DatabaseError):
        db.conn.execute("DELETE FROM audit")
    assert audit.verify_chain(db)["valid"]
    db.conn.execute("DROP TRIGGER audit_no_update")
    db.conn.execute("UPDATE audit SET actor='mallory' WHERE seq=1")
    assert audit.verify_chain(db) == {"valid": False, "events": 1, "broken_at": 1}


def test_csv_export_neutralises_formulas(app, login):
    a = login("analyst")
    _scan(a, 'password = "' + fake_keys()["db_password"] + '"', "=cmd.py")
    csv_text = a.get("/api/reports/export?format=csv").text
    assert ",'=cmd.py," in csv_text or "\n=cmd" not in csv_text
    assert json.loads(a.get("/api/reports/export?format=json").text)["meta"]["config_version"] == 1
