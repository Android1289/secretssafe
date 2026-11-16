"""Detection rules (pattern rules) for known credential formats.

Each rule is data: id, regex, which capture group holds the secret, severity,
an optional minimum entropy, and the remediation text shown to the user.
Generic high-entropy detection lives in ``scanner.py`` because it needs the
configurable threshold.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

RULESET_VERSION = "rules-2026.11.2"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern
    severity: str
    description: str
    remediation: str
    group: int = 0
    min_entropy: float = 0.0
    keywords: tuple[str, ...] = field(default_factory=tuple)


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


ROTATE = "Revoke/rotate the credential at the provider, remove it from the code, load it from an environment variable or secret manager, and purge it from git history if it was committed."

RULES: list[Rule] = [
    Rule("SS001", "AWS Access Key ID",
         _r(r"(?<![A-Z0-9])((?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16})(?![A-Z0-9])"),
         "critical", "Matches the AWS access key ID format (AKIA/ASIA + 16 uppercase alphanumerics).",
         "Deactivate the key in AWS IAM, create a new one, and check CloudTrail for misuse. " + ROTATE, group=1),
    Rule("SS002", "AWS Secret Access Key",
         _r(r"(?i)aws.{0,25}(?:secret|private).{0,25}?['\"=:\s]+['\"]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
         "critical", "40-character base64 value assigned near an 'aws ... secret' keyword.",
         "Rotate the AWS key pair in IAM. " + ROTATE, group=1, min_entropy=3.5),
    Rule("SS003", "GitHub Token",
         _r(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b"),
         "critical", "GitHub personal/OAuth/app token prefix (ghp_, gho_, ghu_, ghs_, ghr_).",
         "Revoke the token at github.com/settings/tokens. " + ROTATE, group=1),
    Rule("SS004", "GitHub Fine-grained PAT",
         _r(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b"),
         "critical", "GitHub fine-grained personal access token prefix (github_pat_).",
         "Revoke the token at github.com/settings/tokens. " + ROTATE, group=1),
    Rule("SS005", "Slack Token",
         _r(r"\b(xox[abposr]-[A-Za-z0-9-]{10,200})\b"),
         "high", "Slack bot/user/app token prefix (xoxb-, xoxp-, ...).",
         "Revoke the token in the Slack app settings. " + ROTATE, group=1),
    Rule("SS006", "Stripe Live Secret Key",
         _r(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,99})\b"),
         "critical", "Stripe live-mode secret or restricted key.",
         "Roll the key in the Stripe dashboard immediately. " + ROTATE, group=1),
    Rule("SS007", "Stripe Test Secret Key",
         _r(r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,99})\b"),
         "medium", "Stripe test-mode key (no real money, but still a credential).",
         "Roll the test key and move it to configuration. ", group=1),
    Rule("SS008", "Google API Key",
         _r(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
         "high", "Google API key format (AIza + 35 chars).",
         "Delete or restrict the key in Google Cloud Console > Credentials. " + ROTATE, group=1),
    Rule("SS009", "Private Key Block",
         _r(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"),
         "critical", "PEM/OpenSSH private key header.",
         "Treat the key pair as compromised: generate a new key pair, replace the public key everywhere it is trusted. " + ROTATE, group=1),
    Rule("SS010", "JSON Web Token",
         _r(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
         "high", "Three base64url segments where header and payload start with '{\"' (eyJ).",
         "Invalidate the session/token (rotate the signing key if it was long-lived). Never commit real tokens.", group=1),
    Rule("SS011", "Credentials in Connection URL",
         _r(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|ftp|https?)://[^:/\s'\"@]{1,64}:([^@/\s'\"]{3,128})@[^\s'\"]+)"),
         "high", "URL with an embedded username:password before '@'.",
         "Change the database/service password and read the URL from an environment variable. " + ROTATE, group=2, min_entropy=2.0),
    Rule("SS013", "SendGrid API Key",
         _r(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
         "high", "SendGrid API key format.", "Delete the key in SendGrid > API Keys. " + ROTATE, group=1),
    Rule("SS014", "Twilio Account/API Key",
         _r(r"\b((?:AC|SK)[0-9a-f]{32})\b"),
         "medium", "Twilio account SID / API key SID format.", "Rotate the Twilio API key. " + ROTATE, group=1),
    Rule("SS015", "Unquoted Credential Assignment (.env/YAML)",
         _r(r"(?i)^\s*(?:export\s+)?[a-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|token)[a-z0-9_.-]*(?<!name)(?<!url)(?<!uri)(?<!path)(?<!file)(?<!_id)(?<!type)(?<!length)(?<!field)\s*[:=]\s*(?=\S*\d)(?=\S*[A-Za-z])([^\s'\"`(){}\[\],;<>$#]{8,120})\s*$"),
         "high", "A credential-named key in a .env/YAML/properties line assigned an unquoted literal value.",
         "Move the value to a secret manager or an untracked .env file (add it to .gitignore) and rotate it. " + ROTATE,
         group=1, min_entropy=3.0),
    Rule("SS012", "Hard-coded Password/Secret Assignment",
         _r(r"(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_.-]*)\s*(?::=|=>|[:=])\s*['\"]([^'\"\s]{8,200})['\"]"),
         "high", "A credential-named variable/key assigned a quoted literal value.",
         "Move the value to an environment variable or secret manager and rotate it. " + ROTATE,
         group=2, min_entropy=2.5),
]

GENERIC_RULE_ID = "SS100"
GENERIC_RULE_NAME = "High-Entropy String"
GENERIC_REMEDIATION = ("Confirm whether this value is a credential. If it is, rotate it and load it from configuration; "
                       "if it is a benign identifier/hash, allowlist its fingerprint with a reason.")

RULES_BY_ID = {r.id: r for r in RULES}


def rule_catalog() -> list[dict]:
    """Serializable description of every rule (for CLI `rules` and the API)."""
    out = [{"id": r.id, "name": r.name, "severity": r.severity, "description": r.description,
            "min_entropy": r.min_entropy} for r in RULES]
    out.append({"id": GENERIC_RULE_ID, "name": GENERIC_RULE_NAME, "severity": "medium",
                "description": "Quoted/assigned token whose Shannon entropy exceeds the configured threshold.",
                "min_entropy": None})
    return out
