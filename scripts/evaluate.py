"""Measure detection effectiveness and write reports/evaluation.md + reports/test_results.md.

    python scripts/evaluate.py

1. Labeled corpus: N seeds x 14 seeded fake credentials (positives) and a large
   set of benign high-entropy values (negatives). Reports TP/FP/FN/TN,
   precision, recall, per-rule coverage and latency.
2. Runs the pytest suite (junit XML) and maps tests to T1..T6/T-final with
   input / expected / actual / evidence / pass-fail rows.
"""
from __future__ import annotations

import random
import statistics
import string
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime
from hashlib import sha1, sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fixtures.fakes import benign_high_entropy_lines, seeded_positive_lines  # noqa: E402
from secretssafe import ENGINE_VERSION  # noqa: E402
from secretssafe.engine import RULESET_VERSION, ScanConfig, scan_content, scan_text  # noqa: E402

REPORTS = ROOT / "reports"
SEEDS = 40


def benign_corpus(n_each: int = 60, seed: int = 99) -> list[str]:
    r = random.Random(seed)
    out = list(benign_high_entropy_lines())
    words = ["user", "order", "invoice", "profile", "settings", "report", "cache", "queue", "worker", "client"]
    for i in range(n_each):
        out.append(f'request_id = "{uuid.UUID(int=r.getrandbits(128))}"')
        out.append(f'commit: {sha1(str(i).encode()).hexdigest()}')
        out.append(f'"integrity": "sha256-{sha256(str(i).encode()).hexdigest()}"')
        out.append(f'checksum = "{sha256(str(i * 7).encode()).hexdigest()}"')
        out.append(f'const route = "/api/v{i % 4}/{r.choice(words)}/{r.choice(words)}/{r.choice(words)}";')
        out.append(f"color = '#{r.randrange(16**6):06x}'")
        out.append(f'className = "{r.choice(words).capitalize()}{r.choice(words).capitalize()}{r.choice(words).capitalize()}Factory"')
        out.append(f'password = os.environ["DB_PASSWORD_{i}"]')
        out.append(f'api_key = "<your-api-key-{i}>"')
        out.append(f'version = "{r.randint(1, 9)}.{r.randint(0, 30)}.{r.randint(0, 99)}"')
        out.append(f'log.info("processed {r.randint(1, 10**6)} records in {r.random():.3f}s")')
    return out


def evaluate_detection() -> dict:
    cfg = ScanConfig()
    pos = [(rid, line) for s in range(SEEDS) for rid, line in seeded_positive_lines(seed=1000 + s)]
    neg = benign_corpus()
    tp = fn = fp = tn = 0
    per_rule: dict[str, list[int]] = {}
    latencies = []
    misses, false_pos = [], []
    for rid, line in pos:
        t0 = time.perf_counter()
        hits = [f for f in scan_text(line, "x.py", cfg) if not f.suppressed]
        latencies.append((time.perf_counter() - t0) * 1000)
        ok = any(f.rule_id == rid for f in hits)
        per_rule.setdefault(rid, [0, 0])
        per_rule[rid][1] += 1
        if ok:
            tp += 1; per_rule[rid][0] += 1
        else:
            fn += 1; misses.append(rid)
    for line in neg:
        t0 = time.perf_counter()
        hits = [f for f in scan_text(line, "x.py", cfg) if not f.suppressed]
        latencies.append((time.perf_counter() - t0) * 1000)
        if hits:
            fp += 1; false_pos.append((hits[0].rule_id, hits[0].snippet))
        else:
            tn += 1
    big = "\n".join((neg * 40)[:20000])
    t0 = time.perf_counter()
    res = scan_content(big, "big.py", cfg)
    big_ms = (time.perf_counter() - t0) * 1000
    k = __import__("fixtures.fakes", fromlist=["fake_keys"]).fake_keys(seed=4242)
    import base64
    hard = [
        ("Key split across two string literals", f'K = "{k["github_token"][:20]}" + "{k["github_token"][20:]}"'),
        ("Base64-encoded credential", f'blob = "{base64.b64encode(k["aws_access_key_id"].encode()).decode()}"'),
        ("Low-entropy password, neutral variable name", 'x = "Summer2024!"'),
        ("Hex API secret without keyword", f'value = "{sha256(b"hard").hexdigest()[:32]}"'),
        ("Password in unquoted YAML", 'password: Tr0ub4dor-and-3'),
        ("Known-format key in a comment", f'# old key {k["stripe_live"]}'),
    ]
    hard_out = [(label, bool([f for f in scan_text(line, "x", cfg) if not f.suppressed])) for label, line in hard]
    return {
        "hard": hard_out,
        "positives": len(pos), "negatives": len(neg), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": tp / (tp + fp) if tp + fp else 1.0, "recall": tp / (tp + fn) if tp + fn else 1.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "per_rule": per_rule, "misses": misses, "false_positives": false_pos[:10],
        "lat_mean": statistics.mean(latencies), "lat_p95": sorted(latencies)[int(len(latencies) * .95)],
        "lat_max": max(latencies), "big_kb": len(big.encode()) / 1024, "big_ms": big_ms, "big_lines": big.count("\n") + 1,
        "big_decision": res.decision,
    }


T_MAP = {
    "T1": ("Seeded fake keys", "16 seeded FAKE credentials (one per rule) + combined file",
           "Each key detected by its specific rule; decision BLOCK naming rule IDs", "test_T1_"),
    "T2": ("High-entropy benign values", "UUIDs, git SHAs, SRI hashes, checksums, colours, CamelCase identifiers, "
           "URL paths, env lookups, placeholders, data URIs", "No active finding; decision PASS", "test_T2_"),
    "T3": ("History scan fixture", "Git repo: commit 2 adds a fake GitHub token, commit 3 'removes' it",
           "History scan finds SS003 at config.py:1 with the exact leaking commit SHA; HEAD scan passes", "test_T3_"),
    "T4": ("Redaction", "Leaky file scanned via dashboard + CLI ingest with tampered unredacted value/snippet",
           "No raw secret in DB, API, CSV/JSON export or audit; tampered ingest rejected/withheld; viewer gets restricted view",
           "test_T4_"),
    "T5": ("Bypass authorization", "Bypass requests/approvals by viewer, analyst, self-approving admin; wrong user, "
           "wrong findings, reuse, expired code", "Only a different admin can approve, with confirmation; code is "
           "one-time, user- and finding-scoped, expiring; every denial is audited", "test_T5_"),
    "T6": ("Regression tests", "Deterministic clean + leaky corpus compared with golden snapshot",
           "Identical decisions/findings/fingerprints to tests/regression_expected.json; deterministic", "test_T6_"),
    "T-final": ("Robustness", "Malformed JSON, oversized body/upload, wrong file type, binary, traversal filename, "
                "SQLi strings, unauthorized request, repeated submission, DB failure, restart",
                "Stable error codes, no stack traces, idempotent duplicates, rollback on failure, data + audit chain "
                "intact after restart", "test_Tfinal_"),
}


def run_pytest() -> tuple[list[dict], dict]:
    xml = REPORTS / "junit.xml"
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}"],
                   cwd=ROOT, capture_output=True, text=True)
    cases = []
    for tc in ET.parse(xml).getroot().iter("testcase"):
        failed = tc.find("failure") is not None or tc.find("error") is not None
        cases.append({"name": tc.get("name"), "file": tc.get("classname"), "time": float(tc.get("time", 0)),
                      "passed": not failed and tc.find("skipped") is None})
    total = len(cases)
    passed = sum(c["passed"] for c in cases)
    return cases, {"total": total, "passed": passed, "rate": passed / total if total else 0}


def main() -> int:
    REPORTS.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    m = evaluate_detection()
    cases, summary = run_pytest()

    ev = [f"# SecretsSafe — Detection Evaluation\n", f"Generated {stamp} · {ENGINE_VERSION} · {RULESET_VERSION} · default thresholds\n",
          "## Labeled corpus\n",
          f"- Positives: **{m['positives']}** seeded fake credentials ({SEEDS} random seeds × 16 rule formats)",
          f"- Negatives: **{m['negatives']}** benign high-entropy / look-alike lines\n",
          "| Metric | Value |", "|---|---|",
          f"| True positives | {m['tp']} |", f"| False negatives | {m['fn']} |", f"| False positives | {m['fp']} |",
          f"| True negatives | {m['tn']} |", f"| Precision | {m['precision']:.3f} |", f"| Recall (coverage) | {m['recall']:.3f} |",
          f"| False-positive rate | {m['fpr']:.3f} |",
          f"| Decision latency per line — mean | {m['lat_mean']:.3f} ms |", f"| — p95 | {m['lat_p95']:.3f} ms |",
          f"| — max | {m['lat_max']:.3f} ms |",
          f"| Throughput: {m['big_lines']} lines / {m['big_kb']:.0f} KB file | {m['big_ms']:.0f} ms (decision {m['big_decision']}) |\n",
          "## Per-rule coverage\n", "| Rule | Detected / seeded |", "|---|---|"]
    ev += [f"| {r} | {d}/{t} |" for r, (d, t) in sorted(m["per_rule"].items())]
    ev += ["", "## False positives observed", ""]
    ev += [f"- {r}: `{s}`" for r, s in m["false_positives"]] or ["- none"]
    ev += ["", "## Hard / evasive cases (honest limitations)", "", "| Case | Detected? |", "|---|---|"]
    ev += [f"| {label} | {'yes' if hit else '**no** (known limitation)'} |" for label, hit in m["hard"]]
    ev += ["", "## Notes", "",
           "- Seeded values are random and fake; real-world recall on unknown formats depends on the generic entropy rule "
           "(SS100) and will be lower than for the 15 known formats.",
           "- Negatives intentionally include the classic entropy-scanner traps (hashes, UUIDs, SRI integrity strings).",
           "- Reproduce: `python scripts/evaluate.py`."]
    (REPORTS / "evaluation.md").write_text("\n".join(ev) + "\n", encoding="utf-8")

    rows = ["# SecretsSafe — Test Results (T1–T6, T-final)\n",
            f"Generated {stamp}. Automated tests: **{summary['passed']}/{summary['total']} passed "
            f"({summary['rate']:.0%})** — acceptance threshold is 80%.\n",
            "| Case | Input | Expected result | Actual result | Evidence | Status |", "|---|---|---|---|---|---|"]
    for key, (title, inp, exp, prefix) in T_MAP.items():
        mine = [c for c in cases if c["name"].startswith(prefix)]
        ok = mine and all(c["passed"] for c in mine)
        actual = f"{sum(c['passed'] for c in mine)}/{len(mine)} tests passed"
        if key == "T1":
            actual += f"; corpus recall {m['recall']:.3f}"
        if key == "T2":
            actual += f"; corpus FP rate {m['fpr']:.3f}"
        evidence = "<br>".join(f"`{c['file'].split('.')[-1]}::{c['name']}`" for c in mine)
        rows.append(f"| **{key}** {title} | {inp} | {exp} | {actual} | {evidence} | {'✅ PASS' if ok else '❌ FAIL'} |")
    rows += ["", "## All automated tests", "", "| Test | File | Time (s) | Result |", "|---|---|---|---|"]
    rows += [f"| {c['name']} | {c['file']} | {c['time']:.3f} | {'pass' if c['passed'] else 'FAIL'} |" for c in cases]
    (REPORTS / "test_results.md").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"tests {summary['passed']}/{summary['total']}  precision {m['precision']:.3f}  recall {m['recall']:.3f}  "
          f"fpr {m['fpr']:.3f}  p95 {m['lat_p95']:.3f}ms")
    print("wrote reports/evaluation.md and reports/test_results.md")
    return 0 if summary["rate"] >= 0.8 else 1


if __name__ == "__main__":
    raise SystemExit(main())
