# Architecture

## 1. Layers

| # | Layer | Code | Responsibility |
|---|---|---|---|
| 1 | Browser interface | `secretssafe/web/` | Validated input forms, explainable output (evidence, reasons and remediation) and confirmations for high-impact actions. Renders only with `textContent` and uses CSP `script-src 'self'`. |
| 1b | CLI and git hook | `secretssafe/cli.py` | Developer entry point, local scanning and fail-closed hook that sends **redacted** results only. |
| 2 | API and service layer | `server/app.py`, `server/services.py`, `server/security.py` | Authentication (sessions and API tokens), RBAC, CSRF, rate limiting, input validation, business rules (incident state machine, bypass and config versions) and stable error codes. |
| 3 | Security engine | `secretssafe/engine/` | Pattern rules, entropy rule, allowlist, redaction, fingerprinting, git diff/history parsing and decision logic. Pure and independently testable functions. |
| 4 | Repository | `server/db.py`, `server/audit.py` | SQLite with parameterized queries, server-generated UUIDs, transactions and an append-only hash-chained audit table. |
| 5 | Test fixtures | `fixtures/`, `tests/` | Runtime-generated fake keys, benign high-entropy corpus, sample projects, history repo and golden regression file. |

Security logic lives in the engine and services, never only in the UI. Every role check, transition rule, redaction check and decision is enforced on the server while the UI only hides unavailable controls.

## 2. Data-flow diagram with trust boundaries

```mermaid
flowchart TB
  subgraph TB1["Trust boundary 1 - Developer workstation (semi-trusted)"]
    direction TB
    DEV(["Developer"]) -->|git commit| HOOK["pre-commit hook"]
    HOOK -->|staged diff| ENG1[["Engine: rules + entropy + allowlist"]]
    ENG1 -->|decision + REDACTED findings| HOOK
    CFG[(".secretssafe.json\nlocal allowlist")] --> ENG1
  end

  subgraph TB2["Trust boundary 2 - Browser (untrusted client)"]
    direction TB
    USER(["Admin / Analyst / Viewer"]) --> UI["Dashboard SPA"]
  end

  subgraph TB3["Trust boundary 3 - Local server (trusted)"]
    direction TB
    API["FastAPI: authN, RBAC, CSRF,\nrate limit, validation"]
    SVC["Services: incidents, bypass,\nconfig versions, trends, export"]
    ENG2[["Engine: server-side scan\n+ re-verification"]]
    DB[("SQLite: users, sessions*, tokens*,\nscans, findings, incidents,\nbypass*, config, allowlist")]
    AUD[("Audit log: append-only,\nSHA-256 hash chain")]
    API --> SVC
    SVC --> DB
    SVC --> ENG2
    API --> AUD
  end

  HOOK -- "HTTP/HTTPS + Bearer token\nredacted JSON (no secrets)" --> API
  HOOK -- "bypass code + fingerprints" --> API
  UI -- "HttpOnly SameSite=Strict cookie\n+ X-CSRF-Token" --> API
  UI -- "paste / upload max 512 KB\n(in memory, not stored)" --> API
  API -- "export: sanitized CSV/JSON" --> USER
```

`*` Stored only as SHA-256 hashes (session IDs, API tokens and bypass codes). Passwords are stored as scrypt hashes.

**What crosses each boundary**

| Flow | Contains raw secret? | Controls |
|---|---|---|
| Staged diff -> engine (TB1) | Yes, in memory only | Never written to disk or log by SecretsSafe |
| Hook/CLI -> API | **No** - redacted value (<=4-char prefix + mask), 24-hex fingerprint and redacted snippet | Bearer token, schema validation, server rejects unredacted values and withholds snippets with detectable secrets, client allowlist re-verified |
| Browser paste/upload -> API | Yes (user-supplied) | Analyst/admin only, CSRF, type/size/encoding checks, scanned in memory and discarded |
| API -> browser / export | No | Role-based field filtering (viewer gets no snippet, fingerprint or full paths) and formula-safe CSV |

## 3. Data model

| Table | Key fields | Notes |
|---|---|---|
| `users` | id (UUID), username, pw_hash (scrypt), role in {admin, analyst, viewer}, active, failed_logins, locked_until | Server-managed accounts |
| `sessions` | id_hash, user_id, csrf, last_seen, expires_at | 30-min idle and 8-h absolute timeout |
| `api_tokens` | id, user_id, token_hash, label, revoked | Used by CLI and pre-commit hook |
| `config_versions` | version, config_json, changed_by, note | Every change creates a new version |
| `allowlist` | id, type, value, rule, reason, expires, created_by, active | Values are fingerprints or globs, never raw secrets |
| `scans` | id, client_scan_id (unique), source, mode, engine_version, ruleset_version, thresholds_json, config_version, decision, decision_reason | Stores full context to reproduce decisions |
| `findings` | scan_id, incident_id, rule_id, severity, confidence, file, line, col, commit_sha, redacted, fingerprint, entropy, reasons_json, remediation, snippet, suppressed(_reason) | Redacted finding records |
| `incidents` | fingerprint (unique), status, occurrences, recurrences, first/last_seen, resolved_at | One record per distinct secret fingerprint |
| `incident_events` | incident_id, actor, from_status, to_status, note, at | Full incident timeline |
| `bypass_requests` | requested_by, fingerprints_json, justification, status, decided_by, code_hash, expires_at, redeemed_at | Scoped one-time exceptions |
| `audit` | seq, at, actor, role, action, target, outcome, ip, details_json, prev_hash, hash | Triggers forbid UPDATE and DELETE |

## 4. Schemas

**Input - CLI ingest (`POST /api/ingest`)**: `{scan_id: uuid, mode: path|staged|history|upload, target, engine_version, ruleset_version, thresholds{}, duration_ms, files_scanned, findings: [<=5000 x {rule_id, severity, fingerprint: ^[0-9a-f]{24}$, redacted: ^.{0,4}\*{8}$, file, line, column, commit?: ^[0-9a-f]{7,40}$, reasons[], remediation, snippet, suppressed, suppressed_reason}]}`. Max body 2 MB.

**Input - dashboard scan**: `{filename <=200, content 1..512 KB UTF-8 text}` or multipart file with allowed extensions in `services.ALLOWED_UPLOAD_EXT`.

**Decision/result**: `{scan_id, decision: PASS|WARN|BLOCK, decision_reason, summary{active, suppressed, by_severity}, new_incidents, recurrences}`.
Decision rule: BLOCK if any non-suppressed finding has severity >= `block_severity` (default *high*), WARN if only lower-severity active findings exist and PASS otherwise.

**Finding evidence**: rule id and name, severity, confidence, location (file:line:col @commit), redacted value, fingerprint, entropy and length, list of reasons (which rule matched, entropy vs threshold and keyword context), recommended action and redacted line.

**Audit event**: `{seq, at (UTC ISO-8601), actor, role, action, target, outcome in {success, failure, denied, rejected, block, warn, pass}, ip, details{} (scrubbed), prev_hash, hash}` with `hash = SHA256(prev_hash || at || actor || action || target || outcome || details_json)`.
Logged actions: `login, logout, password_change, scan_submit, decision, incident_transition, bypass_request, bypass_decide, bypass_redeem, config_change, allowlist_add, allowlist_remove, user_create, user_disable, token_create, token_revoke, export, access_denied, csrf_rejected, audit_verify, server_error, seed_demo`.

**Error format**: `{"error": {"code": "STABLE_CODE", "message": "safe text"}}`. Stable error codes include `UNAUTHENTICATED`, `SESSION_EXPIRED`, `INVALID_CREDENTIALS`, `FORBIDDEN`, `CSRF_FAILED`, `VALIDATION_ERROR`, `MALFORMED_JSON`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_FILE_TYPE`, `BINARY_CONTENT`, `INVALID_ENCODING`, `EMPTY_INPUT`, `UNREDACTED_VALUE`, `DUPLICATE_SUBMISSION`, `INVALID_TRANSITION`, `CONFIRMATION_REQUIRED`, `NOTE_REQUIRED`, `SELF_APPROVAL`, `BYPASS_DENIED`, `ALREADY_DECIDED`, `INVALID_CONFIG`, `INVALID_ALLOWLIST`, `RATE_LIMITED`, `NOT_FOUND` and `INTERNAL_ERROR` (with a reference id and never a stack trace).

## 5. Detection method

1. **Pattern rules** (SS001-SS015): known credential formats (AWS, GitHub, Slack, Stripe, Google, SendGrid, Twilio, JWT, PEM private keys, credentials in URLs and quoted/unquoted credential assignments). Some rules also require a minimum entropy.
2. **Entropy rule** (SS100): quoted or assigned tokens >= `min_token_length` whose Shannon entropy meets or exceeds the threshold (base64-like 4.3 bits/char, lowered by 0.3 next to a credential keyword, while hex-only tokens need 3.7 **and** a keyword). Skips UUIDs, URL-like paths, letters-only identifiers and lines with hash, integrity or commit context.
3. **Placeholder filter**: `example`, `changeme`, `<...>`, `${...}`, `os.environ` and repeated-character fillers are suppressed with a clear reason.
4. **Allowlist**: fingerprint, path glob, rule+path or inline `secretssafe:allow`, each with a reason and optional expiry.
5. **Decision**: one finding per secret per line where the most specific rule wins.

## 6. API endpoints

| Area | Endpoints | Roles |
|---|---|---|
| Auth | `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password` | Any |
| Submission | `POST /api/scans/text`, `POST /api/scans/upload`, `POST /api/ingest` | Admin, analyst |
| Retrieval | `GET /api/scans`, `GET /api/scans/{id}`, `GET /api/incidents`, `GET /api/incidents/{id}`, `GET /api/rules`, `GET /api/trends` | Any (viewer filtered) |
| Workflow | `POST /api/incidents/{id}/transition`, `POST /api/bypass`, `GET /api/bypass`, `POST /api/bypass/redeem` | Admin, analyst (false-positive: admin) |
| Administration | `POST /api/bypass/{id}/decide`, `PUT /api/config`, `GET /api/config/history`, `POST /api/allowlist`, `POST /api/allowlist/{id}/deactivate`, `GET/POST /api/users`, `POST /api/users/{id}/disable`, `GET /api/audit`, `GET /api/audit/verify` | Admin |
| Export | `GET /api/reports/export?format=csv\|json&days=N` | Admin, analyst |
| Tokens | `GET/POST /api/tokens`, `POST /api/tokens/{id}/revoke` | Admin, analyst (own) |
