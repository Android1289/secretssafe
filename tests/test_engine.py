"""Engine tests: T1 seeded fake keys, T2 high-entropy benign values, T4 redaction (engine level),
allowlist and config validation."""
from datetime import date, timedelta

import pytest

from fixtures.fakes import benign_high_entropy_lines, fake_keys, seeded_positive_lines
from secretssafe.engine import ScanConfig, fingerprint, redact, scan_content, scan_text
from secretssafe.engine.allowlist import AllowlistError, validate_entry
from secretssafe.engine.config import ConfigError
from secretssafe.engine.entropy import shannon_entropy


@pytest.mark.parametrize("rule_id,line", seeded_positive_lines(), ids=[r for r, _ in seeded_positive_lines()])
def test_T1_seeded_fake_keys_detected(rule_id, line):
    active = [f for f in scan_text(line, "seed.py", ScanConfig()) if not f.suppressed]
    assert [f.rule_id for f in active] == [rule_id], "exactly the expected rule fires once"
    f = active[0]
    assert f.reasons and f.remediation, "finding is explainable"
    assert f.line == 1 and f.column >= 1


def test_T1_decision_block_names_indicators():
    text = "\n".join(l for _, l in seeded_positive_lines())
    res = scan_content(text, "all.py", ScanConfig())
    assert res.decision == "BLOCK"
    assert "SS001" in res.decision_reason and "SS003" in res.decision_reason


@pytest.mark.parametrize("line", benign_high_entropy_lines(), ids=[f"benign{i:02d}" for i in range(len(benign_high_entropy_lines()))])
def test_T2_benign_high_entropy_not_active(line):
    assert [f for f in scan_text(line, "benign.py", ScanConfig()) if not f.suppressed] == []


def test_T2_clean_file_passes():
    res = scan_content("\n".join(benign_high_entropy_lines()), "benign.py", ScanConfig())
    assert res.decision == "PASS"


def test_entropy_values():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert round(shannon_entropy("ab"), 3) == 1.0


def test_threshold_change_changes_result():
    line = 'session_signing = "' + fake_keys()["generic_secret"] + '"'
    assert scan_text(line, "x", ScanConfig())
    assert not scan_text(line, "x", ScanConfig(entropy_threshold=6.0))


def test_T4_redaction_never_contains_secret():
    for _, line in seeded_positive_lines():
        for f in scan_text(line, "x", ScanConfig()):
            secret_like = line
            assert f.redacted.endswith("********")
            assert len(f.redacted) <= 12
            for k, v in fake_keys().items():
                if len(v) > 12 and v in secret_like:
                    assert v not in f.snippet and v not in f.redacted
            assert "********" in f.snippet


def test_T4_two_secrets_on_one_line_both_redacted():
    k = fake_keys()
    line = f'a = "{k["github_token"]}"; b = "{k["stripe_live"]}"'
    fs = scan_text(line, "x", ScanConfig())
    assert len(fs) == 2
    for f in fs:
        assert k["github_token"] not in f.snippet and k["stripe_live"] not in f.snippet


def test_redact_short_and_fingerprint_stable():
    assert redact("abc") == "********"
    assert fingerprint("x" * 30) == fingerprint("x" * 30)
    assert fingerprint("x" * 30) != fingerprint("y" * 30)
    assert len(fingerprint("z")) == 24


def test_allowlist_fingerprint_path_pragma_and_expiry():
    k = fake_keys()
    line = f'TOKEN = "{k["github_token"]}"'
    fp = fingerprint(k["github_token"])
    cfg = ScanConfig(allowlist=[{"type": "fingerprint", "value": fp, "reason": "test fixture"}])
    f = scan_text(line, "a.py", cfg)[0]
    assert f.suppressed and "fingerprint allowlisted" in f.suppressed_reason

    cfg = ScanConfig(allowlist=[{"type": "path", "value": "tests/**", "reason": "fixtures"}])
    assert scan_text(line, "tests/x/a.py", cfg)[0].suppressed
    assert not scan_text(line, "src/a.py", cfg)[0].suppressed

    assert scan_text(line + "  # secretssafe:allow", "a.py", ScanConfig())[0].suppressed

    past = (date.today() - timedelta(days=1)).isoformat()
    cfg = ScanConfig(allowlist=[{"type": "fingerprint", "value": fp, "reason": "expired", "expires": past}])
    assert not scan_text(line, "a.py", cfg)[0].suppressed


@pytest.mark.parametrize("entry", [
    {"type": "nope", "value": "x", "reason": "abc"},
    {"type": "fingerprint", "value": "not-hex", "reason": "abc"},
    {"type": "path", "value": "x", "reason": ""},
    {"type": "rule_path", "value": "x", "reason": "abc", "rule": "BAD"},
    {"type": "path", "value": "x", "reason": "abc", "expires": "tomorrow"},
])
def test_allowlist_validation_rejects(entry):
    with pytest.raises(AllowlistError):
        validate_entry(entry)


@pytest.mark.parametrize("bad", [{"entropy_threshold": 9}, {"block_severity": "huge"}, {"disabled_rules": ["XX1"]},
                                 {"min_token_length": 1}, {"unknown_key": 1}])
def test_config_validation(bad):
    with pytest.raises(ConfigError):
        ScanConfig.from_dict(bad)


def test_disabled_rule_not_reported():
    line = dict(seeded_positive_lines())["SS001"]
    assert not scan_text(line, "x", ScanConfig(disabled_rules=["SS001"]))
