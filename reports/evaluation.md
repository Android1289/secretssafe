# SecretsSafe - Detection Evaluation

Generated 2026-11-30 17:16 · engine-1.0.0 · rules-2026.11.2 · default thresholds

## Labeled corpus

- Positives: **640** seeded fake credentials (40 random seeds × 16 rule formats)
- Negatives: **676** benign high-entropy / look-alike lines

| Metric | Value |
|---|---|
| True positives | 640 |
| False negatives | 0 |
| False positives | 0 |
| True negatives | 676 |
| Precision | 1.000 |
| Recall (coverage) | 1.000 |
| False-positive rate | 0.000 |
| Decision latency per line - mean | 0.110 ms |
| - p95 | 0.238 ms |
| - max | 1.160 ms |
| Throughput: 20000 lines / 900 KB file | 1298 ms (decision PASS) |

## Per-rule coverage

| Rule | Detected / seeded |
|---|---|
| SS001 | 40/40 |
| SS002 | 40/40 |
| SS003 | 40/40 |
| SS004 | 40/40 |
| SS005 | 40/40 |
| SS006 | 40/40 |
| SS007 | 40/40 |
| SS008 | 40/40 |
| SS009 | 40/40 |
| SS010 | 40/40 |
| SS011 | 40/40 |
| SS012 | 40/40 |
| SS013 | 40/40 |
| SS014 | 40/40 |
| SS015 | 40/40 |
| SS100 | 40/40 |

## False positives observed

- none

## Hard / evasive cases (honest limitations)

| Case | Detected? |
|---|---|
| Key split across two string literals | **no** (known limitation) |
| Base64-encoded credential | **no** (known limitation) |
| Low-entropy password, neutral variable name | **no** (known limitation) |
| Hex API secret without keyword | **no** (known limitation) |
| Password in unquoted YAML | yes |
| Known-format key in a comment | yes |

## Notes

- Seeded values are random and fake, real-world recall on unknown formats depends on the generic entropy rule (SS100) and will be lower than for the 15 known formats.
- Negatives intentionally include the classic entropy-scanner traps (hashes, UUIDs, SRI integrity strings).
- Reproduce: `python scripts/evaluate.py`.
