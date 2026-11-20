"""Server management commands.

    python -m secretssafe.server init-admin --username admin      # prompts for a password
    python -m secretssafe.server seed-demo                         # demo users + CLI token (local demo only)
    python -m secretssafe.server run [--host 127.0.0.1] [--port 8000]
    python -m secretssafe.server verify-audit
"""
from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys

from . import audit
from .app import create_app, create_user_record, issue_token
from .security import ApiError, password_policy

DEMO_USERS = [("admin", "admin"), ("analyst", "analyst"), ("dev", "analyst"), ("viewer", "viewer")]


def _db(args):
    return create_app(args.db).state.db


def init_admin(args) -> int:
    db = _db(args)
    if db.one("SELECT 1 FROM users WHERE role = 'admin'"):
        print("An admin already exists; use the dashboard to manage users.")
        return 1
    pw = os.environ.get("SECRETSSAFE_ADMIN_PASSWORD") or getpass.getpass("New admin password: ")
    try:
        password_policy(pw)
    except ApiError as exc:
        print(exc.message)
        return 2
    create_user_record(db, args.username, pw, "admin")
    audit.record(db, actor="cli", role=None, action="user_create", target=args.username, details={"role": "admin"})
    print(f"Admin '{args.username}' created.")
    return 0


def seed_demo(args) -> int:
    db = _db(args)
    if db.one("SELECT 1 FROM users LIMIT 1"):
        print("Users already exist; seed-demo only runs on an empty database.")
        return 1
    print("Demo accounts (LOCAL DEMO ONLY — change or disable before any shared use):")
    creds = {}
    for name, role in DEMO_USERS:
        pw = f"{name.capitalize()}Demo2026" if args.fixed_passwords else f"{name.capitalize()}-{secrets.token_hex(3)}9"
        create_user_record(db, name, pw, role)
        creds[name] = pw
        print(f"  {name:<8} role={role:<8} password={pw}")
    dev = db.one("SELECT id FROM users WHERE username = 'dev'")
    tok, _ = issue_token(db, dev["id"], "dev laptop CLI")
    audit.record(db, actor="cli", role=None, action="seed_demo", details={"users": len(DEMO_USERS)})
    print("\nCLI token for user 'dev' (shown once):")
    print(f"  export SECRETSSAFE_SERVER=http://127.0.0.1:8000\n  export SECRETSSAFE_TOKEN={tok}")
    return 0


def run(args) -> int:
    import uvicorn
    os.environ["SECRETSSAFE_DB"] = args.db
    uvicorn.run("secretssafe.server.app:create_app", factory=True, host=args.host, port=args.port, log_level="info")
    return 0


def verify(args) -> int:
    res = audit.verify_chain(_db(args))
    print(res)
    return 0 if res["valid"] else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="secretssafe-server")
    p.add_argument("--db", default=os.environ.get("SECRETSSAFE_DB", "data/secretssafe.db"))
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("init-admin"); a.add_argument("--username", default="admin"); a.set_defaults(fn=init_admin)
    sd = sub.add_parser("seed-demo")
    sd.add_argument("--fixed-passwords", action="store_true", help="predictable demo passwords (classroom demo only)")
    sd.set_defaults(fn=seed_demo)
    r = sub.add_parser("run"); r.add_argument("--host", default="127.0.0.1"); r.add_argument("--port", type=int, default=8000)
    r.set_defaults(fn=run)
    sub.add_parser("verify-audit").set_defaults(fn=verify)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
