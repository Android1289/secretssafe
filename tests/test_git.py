"""Git integration: T3 history-scan fixture, staged scan, and the real pre-commit hook."""
import os
import subprocess
import sys

from fixtures.fakes import fake_keys
from secretssafe.engine import ScanConfig
from secretssafe.engine.gitscan import parse_diff, scan_history, scan_staged

from .conftest import ROOT, git


def test_T3_history_scan_finds_removed_secret(repo):
    k = fake_keys(23)
    (repo / "app.py").write_text("print(1)\n")
    git(repo, "add", "."); git(repo, "commit", "-qm", "init")
    (repo / "config.py").write_text(f'GITHUB_TOKEN = "{k["github_token"]}"\n')
    git(repo, "add", "."); git(repo, "commit", "-qm", "leak")
    leak_sha = git(repo, "rev-parse", "HEAD").strip()
    (repo / "config.py").write_text('import os\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n')
    git(repo, "add", "."); git(repo, "commit", "-qm", "remove")

    res = scan_history(str(repo), ScanConfig())
    active = [f for f in res.findings if not f.suppressed]
    assert len(active) == 1
    f = active[0]
    assert f.rule_id == "SS003" and f.file == "config.py" and f.line == 1
    assert f.commit == leak_sha, "evidence points at the exact commit that introduced the secret"
    assert res.decision == "BLOCK"


def test_staged_scan_only_added_lines_with_real_line_numbers(repo):
    k = fake_keys()
    (repo / "a.py").write_text("x = 1\ny = 2\nz = 3\n")
    git(repo, "add", "."); git(repo, "commit", "-qm", "init")
    (repo / "a.py").write_text(f'x = 1\ny = 2\nKEY = "{k["aws_access_key_id"]}"\nz = 3\n')
    git(repo, "add", ".")
    res = scan_staged(str(repo), ScanConfig())
    assert [(f.rule_id, f.line) for f in res.findings] == [("SS001", 3)]


def test_parse_diff_handles_deleted_files():
    diff = "diff --git a/x b/x\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
    assert parse_diff(diff) == []


def _run_cli(args, cwd, env=None):
    e = dict(os.environ, PYTHONPATH=str(ROOT), **(env or {}))
    e.pop("SECRETSSAFE_SERVER", None); e.pop("SECRETSSAFE_TOKEN", None)
    return subprocess.run([sys.executable, "-m", "secretssafe", *args], cwd=cwd, capture_output=True, text=True, env=e)


def test_hook_blocks_secret_commit_and_allows_clean_commit(repo):
    assert _run_cli(["install-hook"], repo).returncode == 0
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    env.pop("SECRETSSAFE_SERVER", None); env.pop("SECRETSSAFE_TOKEN", None)
    (repo / "ok.py").write_text("print('hi')\n")
    git(repo, "add", ".")
    assert subprocess.run(["git", "commit", "-qm", "ok"], cwd=repo, env=env, capture_output=True).returncode == 0
    (repo / "leak.py").write_text(f'K = "{fake_keys()["stripe_live"]}"\n')
    git(repo, "add", ".")
    p = subprocess.run(["git", "commit", "-qm", "leak"], cwd=repo, env=env, capture_output=True, text=True)
    assert p.returncode != 0
    assert "SS006" in p.stderr and "BLOCKED" in p.stderr
    assert fake_keys()["stripe_live"] not in p.stderr + p.stdout, "hook output is redacted"
    # Block bypass code when no server is configured
    p = subprocess.run(["git", "commit", "-qm", "leak"], cwd=repo, env={**env, "SECRETSSAFE_BYPASS": "BP-0000000000000000"},
                       capture_output=True, text=True)
    assert p.returncode != 0


def test_cli_exit_codes_and_json(tmp_path):
    (tmp_path / "clean.py").write_text("x = 1\n")
    assert _run_cli(["scan", str(tmp_path)], tmp_path).returncode == 0
    (tmp_path / "bad.py").write_text(f'K = "{fake_keys()["github_token"]}"\n')
    p = _run_cli(["scan", str(tmp_path), "--format", "json"], tmp_path)
    assert p.returncode == 1 and '"decision": "BLOCK"' in p.stdout
    assert fake_keys()["github_token"] not in p.stdout
    assert _run_cli(["scan", str(tmp_path / "missing")], tmp_path).returncode == 2


def test_cli_skips_binary_and_oversized(tmp_path):
    (tmp_path / "img.bin").write_bytes(b"\x00\x01" + fake_keys()["github_token"].encode())
    (tmp_path / ".secretssafe.json").write_text('{"max_file_bytes": 1000}')
    (tmp_path / "big.txt").write_text("a" * 2000)
    p = _run_cli(["scan", str(tmp_path), "--format", "json"], tmp_path)
    assert '"binary"' in p.stdout and "larger than 1000" in p.stdout and p.returncode == 0
