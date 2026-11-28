# Administrator Guide

## Installation

See the main README for setup with and without Docker. For real non-demo use, create the first admin interactively instead of running `seed-demo`:

```bash
python -m secretssafe.server --db data/secretssafe.db init-admin --username alice
python -m secretssafe.server --db data/secretssafe.db run --host 127.0.0.1 --port 8000
```

| Setting | Default | Purpose |
|---|---|---|
| `SECRETSSAFE_DB` / `--db` | `data/secretssafe.db` | SQLite database file (WAL mode) |
| `SECRETSSAFE_COOKIE_SECURE=1` | off | Enable when serving over HTTPS behind a reverse proxy |
| `--host` | `127.0.0.1` | Keep on localhost unless behind TLS |

## Users and tokens

On the *Users* page, admins can create users (password >=10 chars with letters and digits) and disable users (which immediately revokes their sessions and CLI tokens). Follow least privilege: assign developers **analyst**, assign managers or auditors **viewer** and keep at least two **admin** accounts so bypasses can be approved by someone other than the requester. Locked accounts (5 failed logins) unlock automatically after 15 minutes.

## Rules and thresholds

| Setting | Default | Effect of raising it |
|---|---|---|
| `entropy_threshold` | 4.3 | Fewer generic (SS100) findings, meaning fewer false positives and more misses |
| `hex_entropy_threshold` | 3.7 | Same for hex-only tokens (checked only next to a credential keyword) |
| `min_token_length` | 20 | Shorter tokens are ignored by SS100 |
| `block_severity` | high | Setting `critical` blocks only critical findings while `medium` is stricter |
| `disabled_rules` | none | Disables a selected rule completely |

Each save requires a note and confirmation, creates a new **config version** and logs a before/after diff in the audit table. Every scan stores the version it used. Developers can pull the active policy with `secretssafe sync`.

To verify traceability, scan a sample, change `block_severity` from *high* to *critical*, scan again and compare both scans in *Scan history* (config v1 vs v2) along with the `config_change` event in the audit log.

## Allowlist

Prefer the narrowest entry: **fingerprint** (one value) > **rule_path** (one rule in selected files) > **path** (all rules in selected files). Always provide a reason and set an expiry for temporary exceptions. Closing an incident as *false positive* can create a fingerprint allowlist entry automatically. Entries are deactivated rather than deleted so history stays explainable.

## Bypass approvals

*Bypass requests* lists pending requests with justifications. Approve only if the commit cannot wait and the credential is fake or already rotated. Approval shows a one-time code **once** - share it with the requester over a private channel. Validity is 1 to 24 hours (default 4). Admins cannot approve their own requests.

## Audit log

The audit log is admin-only and supports filtering by action, actor or outcome. Clicking *Verify integrity* recomputes the SHA-256 chain. The CLI equivalent is:

```bash
python -m secretssafe.server --db data/secretssafe.db verify-audit
```

A broken chain indicates rows were modified outside the application. Treat that as a security incident, keep a copy of the database and compare it against the latest backup.

## Backup, restore and recovery

- **Backup** (server can stay running): run `sqlite3 data/secretssafe.db ".backup data/backup-$(date +%F).db"`, or stop the server and copy `secretssafe.db`, `-wal` and `-shm` files together.
- **Restore**: stop the server, replace the DB file, restart and run `verify-audit`.
- **After a crash or restart**: data stays durable via WAL and transactions, while failed requests roll back. Users sign in again if their session expired. In-memory rate-limit counters reset while lockouts persist.
- **Lost admin password**: stop the server, create a recovery admin with `init-admin` or Python `create_user_record`, sign in, disable the old account and record the reason in your incident log.
- **Leaked CLI token**: open *CLI tokens* and click Revoke (or disable the user). Tokens are stored hashed so a database copy does not expose them.
- **Error with a reference id**: search the audit log for `server_error` matching that `ref`.

## Hardening checklist for shared use

Use a TLS reverse proxy with `SECRETSSAFE_COOKIE_SECURE=1`, bind to localhost behind the proxy, remove demo accounts, maintain two admins, run `verify-audit` regularly, schedule `secretssafe scan --history --report` in CI to catch `--no-verify` commits and back up the SQLite database daily.
