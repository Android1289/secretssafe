"""T6 regression tests: scan a deterministic corpus and compare with a stored golden snapshot.

If a rule/threshold change is intentional, regenerate with:
    SECRETSSAFE_UPDATE_GOLDEN=1 pytest tests/test_regression.py
and review the diff of tests/regression_expected.json in the commit.
"""
import json
import os
from pathlib import Path

from fixtures.make_fixtures import clean_project, leaky_project
from secretssafe.engine import RULESET_VERSION, ScanConfig, scan_path

GOLDEN = Path(__file__).with_name("regression_expected.json")


def _snapshot(tmp_path):
    clean_project(tmp_path / "clean")
    leaky_project(tmp_path / "leaky")
    out = {"ruleset_version": RULESET_VERSION}
    for name in ("clean", "leaky"):
        res = scan_path(str(tmp_path / name), ScanConfig())
        out[name] = {
            "decision": res.decision,
            "files_scanned": res.files_scanned,
            "findings": sorted([f.rule_id, f.file, f.line, f.fingerprint, f.severity, f.suppressed] for f in res.findings),
        }
    return out


def test_T6_regression_matches_golden(tmp_path):
    snap = _snapshot(tmp_path)
    if os.environ.get("SECRETSSAFE_UPDATE_GOLDEN") == "1" or not GOLDEN.exists():
        GOLDEN.write_text(json.dumps(snap, indent=1) + "\n")
    expected = json.loads(GOLDEN.read_text())
    assert snap == expected, "detection results changed; review and regenerate the golden file if intended"


def test_T6_regression_deterministic(tmp_path):
    a = _snapshot(tmp_path / "a")
    b = _snapshot(tmp_path / "b")
    assert a == b
