# User Guide (Developer, Analyst and Viewer)

## Roles

| Role | Can | Cannot |
|---|---|---|
| **Viewer** | See overview, trends, incidents and scans in a restricted form (redacted value, rule, severity, status and file name only) | Submit scans, export, see snippets/fingerprints/paths or change anything |
| **Analyst** (also developers using the CLI) | Everything a viewer can, plus run scans, view full redacted evidence, move incidents through the workflow, request bypasses, export reports and create own CLI tokens | Close as false positive, approve bypasses, change rules/thresholds/allowlist, manage users or read the audit log |
| **Admin** | Everything | Approve their **own** bypass request |

## Developers: protect your repository

```bash
pip install -e .
cd your-repo
secretssafe install-hook
```

From now on `git commit` scans only the lines you are adding. Example output:

```
  [CRITICAL] SS001 AWS Access Key ID  (cfg.py:1:12)
      value:      AKIA********   fingerprint: 6783192ebf197c57dff60a41   confidence: 0.99
      line:       AWS_KEY = "AKIA********"
      why:        matched pattern rule SS001 (AWS Access Key ID)
      action:     Deactivate the key in AWS IAM, create a new one ...
Decision: BLOCK - 1 finding(s) at or above 'high' severity (SS001)
```

**What to do when blocked**
1. Remove the value from the file and load it from an environment variable or secret manager.
2. If the credential was *ever* real, rotate it at the provider because deleting it from code is not enough.
3. Run `git add` and commit again.

**If it is a false positive** (test value or public sample): add `# secretssafe:allow` at the end of the line so reviewers can see it, or ask an admin to allowlist its fingerprint. Local allowlist edits in `.secretssafe.json` work on your machine while the dashboard still flags them unless an admin approves the same entry.

**If the commit must go through now**: open the incident in the dashboard and choose *Request commit bypass* with a justification. When a different admin approves it, they provide a one-time code:

```bash
SECRETSSAFE_BYPASS=BP-1234ABCD5678EF90 git commit -m "Emergency fix"
```

On Windows PowerShell:

```powershell
$env:SECRETSSAFE_BYPASS="BP-1234ABCD5678EF90"
git commit -m "Emergency fix"
```

The code works once, only for the approved findings, only for you and expires within 24 hours.

**Reporting to the dashboard**: create a token under *CLI tokens*, then set `SECRETSSAFE_SERVER` and `SECRETSSAFE_TOKEN`. The hook reports automatically while manual scans need `--report`. Only redacted data is sent.

**Other commands**: `secretssafe scan PATH`, `scan --history` (whole repo history), `scan --format json`, `secretssafe rules`, `secretssafe fingerprint` (reads a value with hidden input and prints its fingerprint), `secretssafe sync` (pulls the admin-approved config and allowlist) and `secretssafe uninstall-hook`.

## Analysts: daily workflow

1. **Overview**: open incidents, recurrence rate, MTTR, bypasses used and scan latency.
2. **Incidents**: filter by status, severity or file. Open an incident to see evidence including rule, location and commit, redacted value, entropy, reasons it was flagged, recommended action, history timeline and all occurrences.
3. Move the incident through the workflow:

```
open ---> investigating ---> rotated ---> resolved
  |             |               ^            | (same secret seen again)
  +-------------+---------------+            v
  false positive (admin only)            reopened ---> investigating ...
```

   *Rotated* and *resolved* require confirmation, and *rotated* requires a note explaining what was rotated and where.
4. **New scan**: paste or upload a text file (<=512 KB) for an ad-hoc check. Content is never stored.
5. **Scan history**: every scan records its decision, engine/ruleset/config version and thresholds so the decision can be reproduced.
6. **Trends and reports**: scans per day by decision, findings by rule and severity, incident status, recurrence and false-positive rates and MTTR. *Export CSV* and *Export JSON* produce sanitized reports and log the export in the audit trail.

## Interpreting results

| Decision | Meaning |
|---|---|
| **BLOCK** | At least one active finding is at or above the configured block severity (default *high*). The reason names the triggered rules. |
| **WARN** | Only lower-severity findings were detected (such as a Stripe *test* key or a medium-entropy token). Commit is allowed. |
| **PASS** | No active findings. Suppressed items (placeholders or allowlisted entries) are shown with their reason when using `--show-suppressed` or viewing the scan. |

Confidence ranges from 0 to 1: known prefixes (`AKIA`, `ghp_`, `sk_live_`) score around 0.95+, while keyword-based and pure-entropy findings score lower.
