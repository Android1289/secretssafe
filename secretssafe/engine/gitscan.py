"""Git integration: scan staged changes (pre-commit) and full history.

Only *added* lines are scanned, with real line numbers taken from the
``@@ -a,b +c,d @@`` hunk headers. Git is invoked with an argument list (no
shell) so paths cannot inject commands.
"""
from __future__ import annotations

import re
import subprocess
import time

from .config import ScanConfig
from .scanner import ScanResult, finish, new_result, scan_text

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class GitError(RuntimeError):
    pass


def _git(args: list[str], cwd: str) -> str:
    try:
        p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"git failed: {exc.__class__.__name__}") from None
    if p.returncode != 0:
        msg = p.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GitError(msg[0] if msg else "git command failed")
    return p.stdout.decode("utf-8", "replace")


def parse_diff(diff: str) -> list[dict]:
    """Return [{commit, file, lines:[(no, text)]}] for added lines in a unified diff."""
    chunks: list[dict] = []
    commit = None
    cur = None
    new_no = 0
    for line in diff.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:40]
            cur = None
            continue
        if line.startswith("+++ "):
            path = line[4:]
            if path == "/dev/null":
                cur = None
                continue
            if path.startswith("b/"):
                path = path[2:]
            cur = {"commit": commit, "file": path, "lines": []}
            chunks.append(cur)
            continue
        if line.startswith("--- ") or line.startswith("diff --git") or line.startswith("index "):
            continue
        m = HUNK.match(line)
        if m:
            new_no = int(m.group(1))
            continue
        if cur is None:
            continue
        if line.startswith("+"):
            cur["lines"].append((new_no, line[1:]))
            new_no += 1
        elif line.startswith(" "):
            new_no += 1
    return [c for c in chunks if c["lines"]]


def _scan_chunks(res: ScanResult, chunks: list[dict], config: ScanConfig) -> None:
    seen = set()
    files = set()
    for c in chunks:
        files.add(c["file"])
        text = "\n".join(t for _, t in c["lines"])
        nums = [n for n, _ in c["lines"]]
        for f in scan_text(text, c["file"], config, commit=c["commit"], line_numbers=nums):
            key = (f.fingerprint, f.file, f.commit, f.line)
            if key not in seen:
                seen.add(key)
                res.findings.append(f)
    res.files_scanned = len(files)


def scan_staged(repo: str, config: ScanConfig) -> ScanResult:
    t0 = time.perf_counter()
    res = new_result("staged", repo, config)
    diff = _git(["diff", "--cached", "--no-color", "-U0", "--diff-filter=ACMR", "--no-ext-diff"], repo)
    _scan_chunks(res, parse_diff(diff), config)
    return finish(res, config, t0)


def scan_history(repo: str, config: ScanConfig, max_commits: int = 5000) -> ScanResult:
    t0 = time.perf_counter()
    res = new_result("history", repo, config)
    diff = _git(["log", "--all", "-p", "--no-color", "-U0", "--no-ext-diff", f"-n{int(max_commits)}",
                 "--format=commit %H"], repo)
    _scan_chunks(res, parse_diff(diff), config)
    return finish(res, config, t0)


def repo_root(cwd: str) -> str:
    return _git(["rev-parse", "--show-toplevel"], cwd).strip()
