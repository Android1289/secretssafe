# Limitations and Ethics Statement

## Technical limitations

1. **Pattern and entropy detection is heuristic.** Measured on our labeled corpus, the engine achieves 0 misses on 640 seeded keys across 16 known formats and 0 false positives on 676 benign look-alikes. Real code is more varied, so the evaluation report also documents evasive cases the engine **does not** detect: keys split across string literals, base64-encoded keys, low-entropy passwords in neutrally named variables and hex secrets without a nearby keyword.
2. **Client-side hooks can be skipped** (`git commit --no-verify`, deleting the hook or committing from a machine without SecretsSafe). The bypass workflow makes the *legitimate* exception path auditable without being able to force compliance on an unmanaged machine. Periodic `scan --history --report` in CI acts as the compensating control.
3. **Detection after the fact does not undo exposure.** Once a real key reaches a remote repository, it must be rotated immediately. Rewriting git history (such as `git filter-repo`) is out of scope.
4. **Fingerprints** use truncated SHA-256 without a secret salt so the CLI and server compute identical IDs. High-entropy keys cannot be recovered from them, while a weak password could still be brute-forced by someone who obtains the database.
5. **Single-node local deployment**: SecretsSafe uses SQLite, an in-memory rate limiter and local HTTP by default. It is designed for local or small-team use rather than multi-region production hosting.
6. **Text files only**: binary files, archives, images and notebook binary outputs are skipped and reported as skipped.
7. **Scope of rules**: 15 provider/format rules plus 1 generic entropy rule. Other providers (such as Azure or GCP service-account JSON) rely on the generic assignment and entropy rules.

## Ethics

- **Fake data only.** All credentials in this repository, fixtures, tests and screenshots are random fake values generated at runtime. None is valid at any provider, and no external repositories or targets were scanned.
- **Data minimization.** The tool is built so security reviewers never need to view a full credential. Values are redacted at the source, uploaded files are discarded immediately after scanning and restricted viewers see even fewer fields. This protects developers from unnecessary exposure.
- **Purpose limitation.** Findings and metrics exist to fix leaks and improve engineering safety - not to rank or punish individual developers. Trend reports aggregate by rule and severity rather than by person, while the audit log (which names actors) is admin-only.
- **Transparency.** Every decision explains which rule matched and why so developers know what triggered a block, how to fix it and how to request an accountable exception when needed.
- **Dual use.** A secret scanner could be misused to hunt for secrets in other people's code. SecretsSafe does not ship remote crawling or external scanning features. The CLI scans local paths and the dashboard only scans content explicitly submitted by authorized users.
- **Responsible disclosure.** If the tool uncovers a real credential belonging to a third party (for example inside a dependency), the right action is to notify the owner privately rather than testing or publishing it.
