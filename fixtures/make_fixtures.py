"""Build safe sample inputs under ./samples (git-ignored).

    python fixtures/make_fixtures.py [--out samples]

Creates:
  samples/clean_project/      normal project, high-entropy benign values only  -> PASS
  samples/leaky_project/      seeded FAKE credentials in several files          -> BLOCK
  samples/history_repo/       git repo where a fake key was committed then
                              "removed" in a later commit (still in history)   -> history scan finds it
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fixtures.fakes import benign_high_entropy_lines, fake_keys, seeded_positive_lines  # noqa: E402


def write(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def clean_project(root: Path) -> None:
    write(root / "app.py", "import os\n\nAPI_KEY = os.environ['API_KEY']\n\n\ndef main():\n    print('hello')\n")
    write(root / "config.yaml", "service: billing\nreplicas: 2\nimage_digest: sha256:"
          "a3f5c9e1b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a4c6e8b0d2f4a6\n")
    write(root / "benign_values.py", "\n".join(benign_high_entropy_lines()) + "\n")
    write(root / ".env.example", "STRIPE_KEY=<your-stripe-key>\nDATABASE_URL=postgres://user:changeme@localhost/db\n")
    write(root / "README.md", "# Clean sample\nNothing secret here.\n")


def leaky_project(root: Path) -> None:
    k = fake_keys(seed=11)
    lines = dict(seeded_positive_lines(seed=11))
    write(root / "settings.py", f"DEBUG = True\n{lines['SS001']}\n{lines['SS002']}\n{lines['SS012']}\n")
    write(root / ".env", f"{lines['SS003']}\n{lines['SS011']}\nSTRIPE={k['stripe_live']}\n")
    write(root / "src/maps.js", f"{lines['SS008']}\nexport default mapsKey;\n")
    write(root / "deploy/id_rsa", f"{k['private_key_header']}\nMIIEpAIBAAKCAQEA...fake...\n-----END RSA PRIVATE KEY-----\n")
    write(root / "notes.txt", f"temp slack token for testing: {k['slack_token']}\n")
    write(root / "src/app.py", "import os\nTOKEN = os.environ.get('TOKEN')\n")


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def history_repo(root: Path) -> None:
    k = fake_keys(seed=23)
    root.mkdir(parents=True)
    git(root, "init", "-q")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "config", "user.name", "Fixture Bot")
    git(root, "config", "commit.gpgsign", "false")
    write(root / "app.py", "print('v1')\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "initial commit")
    write(root / "config.py", f'GITHUB_TOKEN = "{k["github_token"]}"\nREGION = "eu-west-1"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "add config")
    write(root / "config.py", 'import os\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\nREGION = "eu-west-1"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "move token to env (but it is still in history!)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples")
    out = Path(ap.parse_args().out)
    if out.exists():
        shutil.rmtree(out)
    clean_project(out / "clean_project")
    leaky_project(out / "leaky_project")
    history_repo(out / "history_repo")
    print(f"Fixtures written to {out.resolve()}")
    for d in sorted(os.listdir(out)):
        print("  -", d)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
