"""SecretsSafe command-line interface.

    secretssafe scan [PATH]            scan a file or directory
    secretssafe scan --staged          scan staged git changes (what the hook runs)
    secretssafe scan --history         scan every commit in the repository
    secretssafe install-hook           install the git pre-commit hook
    secretssafe uninstall-hook
    secretssafe rules                  list detection rules
    secretssafe fingerprint            read a value on stdin, print its fingerprint
    secretssafe allow ...              add an allowlist entry to .secretssafe.json
    secretssafe sync                   pull admin-approved config/allowlist from the dashboard

Exit codes: 0 = PASS/WARN, 1 = BLOCK (credentials found), 2 = usage/config/runtime error.
The CLI never prints or transmits a raw secret: only redacted values and fingerprints.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .engine import allowlist as al
from .engine.config import CONFIG_FILENAME, ConfigError, ScanConfig, find_config, load_config, server_settings
from .engine.gitscan import GitError, repo_root, scan_history, scan_staged
from .engine.redact import fingerprint
from .engine.rules import rule_catalog
from .engine.scanner import ScanResult, scan_path

HOOK_MARKER = "# secretssafe-managed-hook"
COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
          "BLOCK": "\033[1;31m", "WARN": "\033[1;33m", "PASS": "\033[1;32m", "dim": "\033[2m", "end": "\033[0m"}


def _c(key: str, text: str, color: bool) -> str:
    return f"{COLORS[key]}{text}{COLORS['end']}" if color else text


def print_text(res: ScanResult, color: bool, show_suppressed: bool = False) -> None:
    print(f"SecretsSafe {__version__} | {res.engine_version} | {res.ruleset_version}")
    print(f"mode={res.mode} target={res.target} files={res.files_scanned} time={res.duration_ms}ms")
    for f in res.findings:
        if f.suppressed and not show_suppressed:
            continue
        where = f"{f.file}:{f.line}:{f.column}" + (f" @ {f.commit[:10]}" if f.commit else "")
        tag = "SUPPRESSED" if f.suppressed else f.severity.upper()
        print()
        print(f"  [{_c(f.severity, tag, color) if not f.suppressed else _c('dim', tag, color)}] "
              f"{f.rule_id} {f.rule_name}  ({where})")
        print(f"      value:      {f.redacted}   fingerprint: {f.fingerprint}   confidence: {f.confidence}")
        print(f"      line:       {f.snippet}")
        for r in f.reasons:
            print(f"      why:        {r}")
        if f.suppressed:
            print(f"      suppressed: {f.suppressed_reason}")
        else:
            print(f"      action:     {f.remediation}")
    sup = len(res.findings) - len(res.active)
    print()
    print(f"Decision: {_c(res.decision, res.decision, color)} — {res.decision_reason}"
          + (f"  [{sup} suppressed; use --show-suppressed]" if sup and not show_suppressed else ""))
    if res.files_skipped:
        print(_c("dim", f"Skipped {len(res.files_skipped)} file(s) (binary/oversized/symlink).", color))


def _post(url: str, token: str, payload: dict, timeout: float = 8.0) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        return json.loads(r.read().decode() or "{}")


def _get(url: str, token: str, timeout: float = 8.0) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        return json.loads(r.read().decode() or "{}")


def report(res: ScanResult, srv: dict, quiet: bool = False) -> dict | None:
    if not (srv.get("url") and srv.get("token")):
        if not quiet:
            print("Not reported: set SECRETSSAFE_SERVER and SECRETSSAFE_TOKEN to send results to the dashboard.",
                  file=sys.stderr)
        return None
    try:
        out = _post(srv["url"].rstrip("/") + "/api/ingest", srv["token"], res.to_dict())
        if not quiet:
            print(f"Reported to dashboard: scan {out.get('scan_id', '?')}", file=sys.stderr)
        return out
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"Warning: could not report to dashboard ({exc.__class__.__name__}).", file=sys.stderr)
        return None


def cmd_scan(a) -> int:
    start = Path(a.path or ".")
    config, cfg_path = load_config(start, a.config)
    if a.staged or a.history:
        repo = repo_root(str(start if start.is_dir() else start.parent))
        res = scan_staged(repo, config) if a.staged else scan_history(repo, config, a.max_commits)
    else:
        res = scan_path(str(start), config)
    if a.format == "json":
        print(json.dumps(res.to_dict(), indent=2))
    else:
        if cfg_path:
            print(f"config: {cfg_path}")
        print_text(res, color=not a.no_color and sys.stdout.isatty(), show_suppressed=a.show_suppressed)
    if a.report:
        report(res, server_settings(start))
    return 1 if res.decision == "BLOCK" else 0


def cmd_hook(a) -> int:
    """Run by .git/hooks/pre-commit."""
    cwd = os.getcwd()
    try:
        config, _ = load_config(Path(cwd))
        repo = repo_root(cwd)
        res = scan_staged(repo, config)
    except (ConfigError, GitError) as exc:
        print(f"SecretsSafe: {exc}. Commit blocked (fail-closed). Fix the config or run 'git commit --no-verify' "
              f"only with an approved bypass.", file=sys.stderr)
        return 2
    srv = server_settings(Path(cwd))
    color = sys.stderr.isatty()
    if res.findings:
        _stdout, sys.stdout = sys.stdout, sys.stderr
        try:
            print_text(res, color)
        finally:
            sys.stdout = _stdout
    report(res, srv, quiet=True)
    if res.decision != "BLOCK":
        return 0

    bypass = os.environ.get("SECRETSSAFE_BYPASS")
    if bypass:
        fps = sorted({f.fingerprint for f in res.active})
        if not (srv.get("url") and srv.get("token")):
            print("SecretsSafe: a bypass code needs SECRETSSAFE_SERVER and SECRETSSAFE_TOKEN to be verified.",
                  file=sys.stderr)
            return 1
        try:
            out = _post(srv["url"].rstrip("/") + "/api/bypass/redeem", srv["token"],
                        {"code": bypass, "fingerprints": fps, "scan_id": res.scan_id})
            if out.get("ok"):
                print(f"SecretsSafe: approved bypass {out.get('bypass_id')} redeemed; commit allowed and audited.",
                      file=sys.stderr)
                return 0
        except urllib.error.HTTPError:
            pass
        except (urllib.error.URLError, OSError, ValueError):
            print("SecretsSafe: dashboard unreachable, bypass cannot be verified.", file=sys.stderr)
            return 1
        print("SecretsSafe: bypass code rejected (invalid, expired, used, or not for these findings).",
              file=sys.stderr)
        return 1
    print("\nCommit BLOCKED. Remove the secret (see 'action' above), or ask an admin for a bypass in the dashboard "
          "and retry with SECRETSSAFE_BYPASS=<code>.", file=sys.stderr)
    return 1


def _hook_path(repo: str) -> Path:
    from .engine.gitscan import _git
    hooks = _git(["rev-parse", "--git-path", "hooks"], repo).strip()
    p = Path(hooks)
    if not p.is_absolute():
        p = Path(repo) / p
    return p / "pre-commit"


def cmd_install_hook(a) -> int:
    repo = repo_root(a.repo or os.getcwd())
    hook = _hook_path(repo)
    if hook.exists() and HOOK_MARKER not in hook.read_text(errors="replace") and not a.force:
        print(f"A different pre-commit hook already exists at {hook}. Use --force to replace it "
              f"(a backup will be kept).", file=sys.stderr)
        return 2
    if hook.exists() and HOOK_MARKER not in hook.read_text(errors="replace"):
        hook.rename(hook.with_suffix(".bak"))
    hook.parent.mkdir(parents=True, exist_ok=True)
    py = sys.executable.replace("\\", "/")
    pkg_root = str(Path(__file__).resolve().parent.parent).replace("\\", "/")
    hook.write_text(
        "#!/bin/sh\n"
        f"{HOOK_MARKER}\n"
        "# Blocks commits that add credentials. Installed by `secretssafe install-hook`.\n"
        f'PYTHONPATH="{pkg_root}{os.pathsep}$PYTHONPATH" exec "{py}" -m secretssafe hook\n',
        encoding="utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed pre-commit hook: {hook}")
    return 0


def cmd_uninstall_hook(a) -> int:
    repo = repo_root(a.repo or os.getcwd())
    hook = _hook_path(repo)
    if hook.exists() and HOOK_MARKER in hook.read_text(errors="replace"):
        hook.unlink()
        bak = hook.with_suffix(".bak")
        if bak.exists():
            bak.rename(hook)
        print("Removed SecretsSafe pre-commit hook.")
        return 0
    print("No SecretsSafe hook installed.")
    return 0


def cmd_rules(a) -> int:
    for r in rule_catalog():
        print(f"{r['id']}  {r['severity']:<8}  {r['name']}\n        {r['description']}")
    return 0


def cmd_fingerprint(a) -> int:
    value = getpass.getpass("Value (hidden): ") if sys.stdin.isatty() else sys.stdin.read().strip()
    if not value:
        print("empty value", file=sys.stderr)
        return 2
    print(fingerprint(value))
    return 0


def _config_file(start: Path) -> Path:
    return find_config(start) or (Path(repo_root(str(start))) if (start / ".git").exists() else start) / CONFIG_FILENAME


def cmd_allow(a) -> int:
    path = _config_file(Path.cwd())
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    entry = {"type": a.type, "value": a.value, "reason": a.reason}
    if a.rule:
        entry["rule"] = a.rule
    if a.expires:
        entry["expires"] = a.expires
    al.validate_entry(entry)
    data.setdefault("allowlist", []).append(entry)
    ScanConfig.from_dict({k: v for k, v in data.items() if k != "server"})
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Added {a.type} allowlist entry to {path}")
    return 0


def cmd_sync(a) -> int:
    srv = server_settings(Path.cwd())
    if not (srv.get("url") and srv.get("token")):
        print("Set SECRETSSAFE_SERVER and SECRETSSAFE_TOKEN first.", file=sys.stderr)
        return 2
    remote = _get(srv["url"].rstrip("/") + "/api/config/effective", srv["token"])
    path = _config_file(Path.cwd())
    local = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    merged = {**remote["config"]}
    if "server" in local:
        merged["server"] = local["server"]
    ScanConfig.from_dict({k: v for k, v in merged.items() if k != "server"})
    path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    print(f"Synced config version {remote.get('version')} to {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secretssafe", description="Developer credential leakage preventer")
    p.add_argument("--version", action="version", version=f"secretssafe {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a path, staged changes, or git history")
    s.add_argument("path", nargs="?")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--staged", action="store_true")
    g.add_argument("--history", action="store_true")
    s.add_argument("--max-commits", type=int, default=5000)
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--config")
    s.add_argument("--report", action="store_true", help="send redacted results to the dashboard")
    s.add_argument("--show-suppressed", action="store_true")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(fn=cmd_scan)

    sub.add_parser("hook", help=argparse.SUPPRESS).set_defaults(fn=cmd_hook)
    for name, fn in (("install-hook", cmd_install_hook), ("uninstall-hook", cmd_uninstall_hook)):
        h = sub.add_parser(name)
        h.add_argument("--repo")
        if name == "install-hook":
            h.add_argument("--force", action="store_true")
        h.set_defaults(fn=fn)
    sub.add_parser("rules").set_defaults(fn=cmd_rules)
    sub.add_parser("fingerprint").set_defaults(fn=cmd_fingerprint)
    w = sub.add_parser("allow", help="add an allowlist entry to .secretssafe.json")
    w.add_argument("type", choices=["fingerprint", "path", "rule_path"])
    w.add_argument("value")
    w.add_argument("--reason", required=True)
    w.add_argument("--rule")
    w.add_argument("--expires")
    w.set_defaults(fn=cmd_allow)
    sub.add_parser("sync").set_defaults(fn=cmd_sync)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ConfigError, al.AllowlistError) as exc:
        print(f"Config error: {exc}", file=sys.stderr)
    except GitError as exc:
        print(f"Git error: {exc}", file=sys.stderr)
    except FileNotFoundError as exc:
        print(f"Not found: {exc}", file=sys.stderr)
    except (urllib.error.URLError, OSError) as exc:
        print(f"Error: {exc.__class__.__name__}", file=sys.stderr)
    return 2
