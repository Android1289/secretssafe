# SecretsSafe: Developer Credential Leakage Preventer

SecretsSafe helps development teams catch API keys, tokens, private keys and hardcoded passwords before they ever reach a Git repository. It combines a fast local CLI scanner and pre-commit Git hook with a redacted FastAPI web dashboard where teams can triage incidents, approve one-time emergency bypasses and track recurrence over time without storing raw secrets.

## Architecture Overview

SecretsSafe uses a five-layer design separating the browser UI, CLI and pre-commit hook, FastAPI service layer, pure-Python security engine, SQLite repository with an append-only audit log and sanitized test fixtures.

```text
            developer laptop                              local server (FastAPI + SQLite)
      ┌──────────────────────────┐   redacted JSON   ┌───────────────────────────────────────┐
      │ git commit               │ ────────────────> │ /api/ingest  -> incidents, recurrence │
      │  └ pre-commit hook       │  (Bearer token)   │ dashboard    -> evidence, workflow    │
      │    └ secretssafe engine  │ <──────────────── │ bypass codes -> one-time, admin-only  │
      │      rules+entropy+allow │   bypass verify   │ audit log    -> append-only, hashed   │
      └──────────────────────────┘                   └───────────────────────────────────────┘
```

### Requirements Mapping

| Requirement | Where |
|---|---|
| FR-1 CLI scanner | `secretssafe scan [path]`, `--staged` and `--history` in `secretssafe/cli.py` |
| FR-2 Entropy and pattern rules | 15 pattern rules plus Shannon-entropy rule in `secretssafe/engine/rules.py` and `secretssafe/engine/scanner.py` |
| FR-3 Allowlist | Fingerprint, path, rule+path and inline pragma with reason and expiry in `secretssafe/engine/allowlist.py` and dashboard Allowlist |
| FR-4 Git-hook integration | `secretssafe install-hook` pre-commit blocking and admin bypass codes in `secretssafe/cli.py` and `secretssafe/engine/gitscan.py` |
| FR-5 Redacted dashboard | Web UI at `http://127.0.0.1:8000` in `secretssafe/web/` and `secretssafe/server/app.py` |
| FR-6 Incident workflow | `open`, `investigating`, `rotated`, `resolved` and `false_positive` with auto-reopen on recurrence in `secretssafe/server/services.py` |
| FR-7 Trend reports | Recurrence rate, MTTR, false-positive rate, rule/severity charts and sanitized CSV/JSON export in dashboard Trends and reports |

## Directory Structure

```text
secretssafe/
├── .dockerignore                  Docker build ignore rules
├── .gitignore                     Git ignore rules for local data and caches
├── .secretssafe.json              Default scanner thresholds and fixture allowlist
├── Dockerfile                     Slim Python 3.12 container image definition
├── docker-compose.yml             Compose service with persistent SQLite volume
├── pyproject.toml                 Package metadata, CLI entry points and pytest config
├── requirements.txt               Runtime and test dependencies
├── README.md                      Project overview, setup and usage guide
├── docs/                          Architecture, threat model, test plan, guides and screenshots
│   ├── ADMIN_GUIDE.md
│   ├── ARCHITECTURE.md
│   ├── LIMITATIONS_ETHICS.md
│   ├── TEST_PLAN.md
│   ├── THREAT_MODEL.md
│   ├── USER_GUIDE.md
│   └── screenshots/
├── fixtures/                      Runtime fake-credential generator and sample builders
├── reports/                       Generated evaluation metrics and test results
├── scripts/                       Detection effectiveness and metric evaluation runner
├── secretssafe/
│   ├── cli.py                     CLI commands and fail-closed pre-commit hook
│   ├── engine/                    Pattern rules, entropy, allowlist, redaction and git scan
│   ├── server/                    FastAPI API, RBAC, CSRF, SQLite repo and audit chain
│   └── web/                       Vanilla JS dashboard UI with strict CSP
└── tests/                         Automated pytest suite (T1-T6, T-final and regression)
```

## Setup With and Without Docker

### Option 1: Setup With Docker

Requirements: Docker Desktop or Docker Engine with Docker Compose installed.

1. Build and start the container in the background:

```bash
docker compose up -d --build
```

2. Seed the local demo accounts once (only needed on a fresh database):

```bash
docker compose exec secretssafe python -m secretssafe.server seed-demo --fixed-passwords
```

3. Open the dashboard in your browser at `http://127.0.0.1:8000`. All SQLite records and audit logs persist in the `secretssafe_data` volume across container restarts.

4. Stop the container when finished:

```bash
docker compose down
```

### Option 2: Setup Without Docker

Requirements: Python 3.10+ and Git installed locally.

1. Create and activate a virtual environment:

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

On macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

2. Install the package with test dependencies:

```bash
pip install -e ".[test]"
```

3. Generate safe fake sample projects for local testing:

```bash
python fixtures/make_fixtures.py
```

4. Create local demo accounts and print a CLI token once:

```bash
python -m secretssafe.server seed-demo --fixed-passwords
```

Demo accounts created for local testing:
- `admin` / `AdminDemo2026` (Administrator)
- `analyst` / `AnalystDemo2026` (Operator and Analyst)
- `dev` / `DevDemo2026` (Developer Analyst)
- `viewer` / `ViewerDemo2026` (Restricted Viewer)

For non-demo setups, omit `--fixed-passwords` or create an admin interactively with `python -m secretssafe.server init-admin --username admin`.

5. Start the local web dashboard:

```bash
python -m secretssafe.server run
```

Open `http://127.0.0.1:8000` in your browser.

## Step-by-Step Usage, Testing and CLI Guide

**How to run commands in this guide:**
- **Single-line command blocks** contain one command that you can paste and press Enter immediately.
- **Multi-line command blocks** contain sequential steps that you should run one line at a time in the same terminal session (Wait for each command to finish before running the next).

### Step 1: Run CLI Scans and History Scans

Scan a clean project, a leaky project with fake credentials and a Git repository's full commit history:

```bash
secretssafe scan samples/clean_project
secretssafe scan samples/leaky_project
```

To scan commit history inside a Git repository, move into the repository directory and pass `--history`:

```bash
cd samples/history_repo
secretssafe scan --history
```

Exit codes are `0` for PASS or WARN, `1` for BLOCK and `2` for configuration or runtime errors. You can also list active rules with `secretssafe rules` or output redacted JSON with `secretssafe scan samples/leaky_project --format json`.

![SecretsSafe CLI scan and history output](docs/screenshots/15_cli_scan.png)

### Step 2: Install the Pre-Commit Git Hook

Inside any Git repository you want to protect, install the hook:

```bash
secretssafe install-hook
```

Every `git commit` now scans staged added lines automatically and blocks the commit if a high or critical credential is detected. To send redacted scan reports to the dashboard, set `SECRETSSAFE_SERVER` and `SECRETSSAFE_TOKEN` using the token from `seed-demo` or the dashboard *CLI tokens* page:

On Windows PowerShell:

```powershell
$env:SECRETSSAFE_SERVER="http://127.0.0.1:8000"
$env:SECRETSSAFE_TOKEN="sst_your_token_here"
secretssafe scan samples/leaky_project --report
```

On macOS or Linux:

```bash
export SECRETSSAFE_SERVER=http://127.0.0.1:8000
export SECRETSSAFE_TOKEN=sst_your_token_here
secretssafe scan samples/leaky_project --report
```

### Step 3: Sign In and Review the Redacted Dashboard

Open `http://127.0.0.1:8000` and sign in with an account matching your role (for example `admin` or `analyst`). Restricted `viewer` accounts see redacted summaries only without snippets, fingerprints or export controls.

![SecretsSafe login screen](docs/screenshots/01_login.png)

The **Overview** page shows open incidents, recurrence rate, average scan latency, scans per day and findings grouped by rule. All credential values remain masked with at most a 4-character prefix plus asterisks.

![SecretsSafe redacted dashboard overview](docs/screenshots/02_overview.png)

### Step 4: Triage Incidents Through the Workflow

Open any incident from the **Incidents** page to inspect rule evidence, file location, entropy, redacted snippet, recommended remediation and timeline history. Analysts move incidents through `open`, `investigating`, `rotated` and `resolved`. High-impact actions require confirmation and notes, and if the same secret fingerprint appears again later, the incident reopens automatically and increments recurrence count.

![SecretsSafe incident detail and workflow view](docs/screenshots/04_incident_detail.png)

### Step 5: Manage Allowlist Entries and Emergency Bypass Codes

When a developer must commit an already-rotated or fake fixture key urgently, they request a bypass from the incident page with a justification. A different administrator reviews and approves the request on **Bypass requests** to issue a one-time, user-bound and finding-bound code:

```bash
SECRETSSAFE_BYPASS=BP-XXXXXXXXXXXXXXXX git commit -m "Commit approved fixture"
```

![SecretsSafe bypass requests view](docs/screenshots/06_bypass.png)

For verified false positives or safe paths, administrators manage scoped fingerprint, path or rule+path entries with mandatory reasons and optional expiry dates on the **Allowlist** page.

![SecretsSafe allowlist management view](docs/screenshots/10_allowlist.png)

### Step 6: Inspect Trend Reports and Export Sanitized Data

Open **Trends and reports** to view scans per day, findings by severity, incident status breakdown, recurrence rate, false-positive rate and mean time to resolve (MTTR). Authorized users can export formula-safe CSV or sanitized JSON reports, and every export is recorded in the append-only audit log.

![SecretsSafe trend reports and export view](docs/screenshots/07_reports.png)

### Step 7: Run the Automated Test Suite and Evaluation Script

Run the full automated pytest suite and the corpus evaluation script:

```bash
pytest -q
python scripts/evaluate.py
```

`pytest` verifies all 87 automated unit, CLI, Git-hook, RBAC, CSRF, redaction and robustness tests. `scripts/evaluate.py` measures rule coverage, false positives, false negatives and decision latency on 640 seeded fake keys and 676 benign high-entropy lines, updating `reports/evaluation.md` and `reports/test_results.md`.

![SecretsSafe automated test suite and evaluation output](docs/screenshots/16_cli_tests.png)

## Passed Test Cases Summary

| Test Case | What It Tests | Expected Behavior | Status |
|---|---|---|---|
| T1 | 16 seeded fake credential formats plus combined leaky file | Every rule catches its matching fake key with explanation and combined scan returns BLOCK naming triggered rules | Pass |
| T2 | High-entropy benign tokens (UUIDs, git SHAs, SRI hashes, checksums, placeholders) | Zero active findings and PASS decision with zero false positives across 676 negative corpus lines | Pass |
| T3 | Git history scan fixture where a key was added then deleted in a later commit | `scan --history` catches the removed GitHub token at its exact leaking commit SHA while HEAD passes | Pass |
| T4 | End-to-end redaction across CLI, API, SQLite DB, exports, audit log and viewer role | Zero raw secrets stored or exposed, tampered unredacted ingest rejected and viewer receives restricted fields only | Pass |
| T5 | Bypass request and approval authorization rules | Only a different admin can approve with confirmation, codes are one-time, user-bound, finding-bound and expiring | Pass |
| T6 | Deterministic regression suite against golden snapshot | Decisions, rule IDs, lines, fingerprints and suppressions match `tests/regression_expected.json` identically | Pass |
| T-final | Malformed JSON, oversized payloads, `.exe`/binary uploads, path traversal, SQLi, rate limits, safe failures and restart recovery | Stable JSON error codes with zero stack traces, duplicate submission protection and intact SQLite data plus audit chain after restart | Pass |

Measured detection metrics on default thresholds: **87 / 87 automated tests passed (100%)**, **1.000 recall (640 / 640 seeded fake keys)**, **0 false positives and 0 false negatives across 676 benign lines** and **0.110 ms mean / 0.238 ms p95 decision latency per line**.

## Project Documentation and Guides

- **Architecture and Data Flow**: Covers the five-layer system layout, Mermaid trust-boundary data-flow diagram, SQLite schema and API contract. Read the full document in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Threat Model and Mitigations**: Maps 16 STRIDE threats across credentials, sessions, bypasses, uploads and audit logs to concrete controls and automated tests. Read the full document in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **Test Plan and Measured Results**: Documents test levels, mandatory cases T1 through T-final and measured coverage, precision, recall and latency numbers. Read [docs/TEST_PLAN.md](docs/TEST_PLAN.md), [reports/test_results.md](reports/test_results.md) and [reports/evaluation.md](reports/evaluation.md).
- **User and Administrator Guide**: Walks developers, analysts and viewers through CLI and dashboard workflows while covering admin user management, config versioning, audit verification and database recovery. Read [docs/USER_GUIDE.md](docs/USER_GUIDE.md) and [docs/ADMIN_GUIDE.md](docs/ADMIN_GUIDE.md).
- **Limitations and Ethics Statement**: Explains heuristic detection limits, client-hook bypass considerations, fake-only test data and responsible disclosure principles. Read [docs/LIMITATIONS_ETHICS.md](docs/LIMITATIONS_ETHICS.md).

All sample credentials in this repository are randomly generated fakes created at runtime and none is valid at any real provider.
