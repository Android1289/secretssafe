# Test Plan

## Scope and approach

| Level | Tool | Location |
|---|---|---|
| Unit (engine) | pytest | `tests/test_engine.py` |
| Integration (git, real hook and CLI processes) | pytest + temporary git repos | `tests/test_git.py` |
| API and security (authN, RBAC, CSRF, validation and failures) | pytest + FastAPI TestClient on temp SQLite DB | `tests/test_api.py` |
| Regression | Golden snapshot | `tests/test_regression.py`, `tests/regression_expected.json` |
| Effectiveness measurement | Labeled corpus | `scripts/evaluate.py` -> `reports/evaluation.md` |
| Manual and UI verification | Browser and CLI | Real screenshots in `docs/screenshots/` |

All test inputs are **safe**: fake credentials generated at runtime by `fixtures/fakes.py` (random, assembled from fragments and valid at no provider). No external targets are contacted.

Run everything with `pytest` (around 10 s) followed by `python scripts/evaluate.py`.
Acceptance target: at least 80% automated tests pass with zero open critical authorization, injection, secret-exposure or unsafe-file defects. Current results are recorded in [reports/test_results.md](../reports/test_results.md).

## Mandatory evaluation cases

| Case | Input | Expected | Automated by |
|---|---|---|---|
| **T1** Seeded fake keys | One fake credential per rule (16 formats) plus a combined file | Each detected by its specific rule once with reasons and remediation. Combined file triggers BLOCK naming rule IDs. | `test_T1_seeded_fake_keys_detected[*]`, `test_T1_decision_block_names_indicators` |
| **T2** High-entropy benign | UUIDs, git SHAs, SRI hashes, sha256 checksums, colours, CamelCase identifiers, URL paths, `os.environ`/`getenv`, placeholders, data URIs and `secret_name:`/`token_url:` keys | No active findings and PASS decision | `test_T2_*` plus 676-line negative corpus in evaluation |
| **T3** History scan fixture | Repo where commit 2 adds a fake GitHub token and commit 3 replaces it with an env lookup | `--history` finds SS003 at `config.py:1` with commit 2's SHA while current files PASS | `test_T3_history_scan_finds_removed_secret` |
| **T4** Redaction | Leaky content via dashboard and CLI ingest, tampered ingest with raw value/snippet and viewer access | No raw secret in API responses, DB dump, CSV/JSON export or audit. Tampered input is rejected or withheld. Viewer gets no snippet, fingerprint or export. | `test_T4_*` (6 tests) |
| **T5** Bypass authorization | Viewer request, analyst approval, admin self-approval, missing confirmation, wrong fingerprints, different user, reuse and expiry | Only another admin can approve with confirmation. Code is one-time, user-bound, finding-bound and expiring. All denials are logged. | `test_T5_*` (4 tests) |
| **T6** Regression | Deterministic clean and leaky corpus | Matches golden snapshot across decision, rule, file, line, fingerprint, severity and suppression deterministically across runs | `test_T6_*` |
| **T-final** | Malformed JSON, 3 MB body, 600 KB upload, `.exe`, binary, `../../etc/passwd.txt`, SQLi strings, unauthenticated/forged token, duplicate submission, dropped DB table and app restart | Stable error codes, no stack traces, 409 on duplicates, rollback on failure and data plus audit chain remain valid after restart | `test_Tfinal_*` (8 tests) |

## Additional security tests

CSRF rejection, unauthenticated access, login lockout without user enumeration, idle session expiry, security headers, rate limiting, append-only hash-chain tamper detection, CSV formula neutralization, server re-verification of client allowlists, config versioning and traceability, incident state machine and recurrence, real pre-commit hook blocking and CLI exit codes with skipping of binary/oversized files.

## Metrics reported (rule-based project)

Coverage (recall) per rule, false positives, false negatives, precision, false-positive rate, decision latency (mean, p95 and max per line) and throughput on a 900 KB file are recorded in [reports/evaluation.md](../reports/evaluation.md), including a table of evasive cases the engine does **not** catch.

## Manual checks

1. Login page rejects wrong passwords with a generic message.
2. Analyst scans a clean sample to get PASS and scans a leaky sample to get BLOCK with named rules and evidence.
3. Viewer opens an incident to see a redacted view without snippet or fingerprint. Opening `#/audit` shows not available and logs `access_denied`.
4. Admin changes `block_severity` and re-scans to observe WARN while config history and audit log track both versions.
5. Export CSV and JSON files and confirm all secret values remain masked.
6. Audit log integrity check passes.
