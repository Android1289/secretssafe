import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from secretssafe.server.app import create_app, create_user_record, issue_token  # noqa: E402

PW = {"admin": "AdminPass123", "admin2": "Admin2Pass123", "analyst": "AnalystPass123", "viewer": "ViewerPass123"}
ROLES = {"admin": "admin", "admin2": "admin", "analyst": "analyst", "viewer": "viewer"}


@pytest.fixture
def app(tmp_path):
    a = create_app(str(tmp_path / "test.db"))
    for u, r in ROLES.items():
        create_user_record(a.state.db, u, PW[u], r)
    a.state.db_path = str(tmp_path / "test.db")
    return a


class Client:
    """TestClient that remembers the CSRF token after login."""

    def __init__(self, app, user=None):
        self.c = TestClient(app)
        self.csrf = None
        if user:
            r = self.c.post("/api/auth/login", json={"username": user, "password": PW[user]})
            assert r.status_code == 200, r.text
            self.csrf = r.json()["csrf"]

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, **kw):
        kw.setdefault("headers", {})["X-CSRF-Token"] = self.csrf or ""
        return self.c.post(url, **kw)

    def put(self, url, **kw):
        kw.setdefault("headers", {})["X-CSRF-Token"] = self.csrf or ""
        return self.c.put(url, **kw)


@pytest.fixture
def login(app):
    return lambda user=None: Client(app, user)


@pytest.fixture
def token(app):
    def make(user="analyst"):
        uid = app.state.db.one("SELECT id FROM users WHERE username = ?", (user,))["id"]
        return issue_token(app.state.db, uid, "test")[0]
    return make


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "Tester")
    git(r, "config", "commit.gpgsign", "false")
    return r
