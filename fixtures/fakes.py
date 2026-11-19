"""Generate FAKE credentials for tests and demos.

Values are random and assembled from fragments at runtime, so this source
file contains no credential-looking literal (keeps GitHub push protection and
SecretsSafe itself quiet on this repository). None of these values is valid
at any provider.
"""
from __future__ import annotations

import random
import string

UP = string.ascii_uppercase
ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"


def _rand(chars: str, n: int, rng: random.Random) -> str:
    return "".join(rng.choice(chars) for _ in range(n))


def fake_keys(seed: int = 7) -> dict[str, str]:
    r = random.Random(seed)
    return {
        "aws_access_key_id": "AK" + "IA" + _rand(UP + string.digits, 16, r),
        "aws_secret_access_key": _rand(B64, 40, r),
        "github_token": "gh" + "p_" + _rand(ALNUM, 36, r),
        "github_pat": "github" + "_pat_" + _rand(ALNUM + "_", 82, r),
        "slack_token": "xo" + "xb-" + "-".join(_rand(string.digits, 12, r) for _ in range(2)) + "-" + _rand(ALNUM, 24, r),
        "stripe_live": "sk" + "_live_" + _rand(ALNUM, 24, r),
        "stripe_test": "sk" + "_test_" + _rand(ALNUM, 24, r),
        "google_api": "AI" + "za" + _rand(ALNUM + "_-", 35, r),
        "private_key_header": "-----BEGIN RSA " + "PRIVATE KEY-----",
        "jwt": "ey" + "J" + _rand(ALNUM, 20, r) + ".ey" + "J" + _rand(ALNUM, 30, r) + "." + _rand(ALNUM + "_-", 43, r),
        "db_password": _rand(ALNUM, 6, r) + "!" + _rand(ALNUM, 7, r),
        "sendgrid": "S" + "G." + _rand(ALNUM, 22, r) + "." + _rand(ALNUM, 43, r),
        "generic_secret": _rand(ALNUM, 32, r),
        "twilio_sid": "S" + "K" + _rand("0123456789abcdef", 32, r),
        "env_password": _rand(ALNUM, 7, r) + "7-" + _rand(ALNUM, 7, r),
    }


def seeded_positive_lines(seed: int = 7) -> list[tuple[str, str]]:
    """(expected_rule_id, line) pairs that MUST be detected (T1)."""
    k = fake_keys(seed)
    return [
        ("SS001", f'aws_access_key_id = "{k["aws_access_key_id"]}"'),
        ("SS002", f'aws_secret_access_key = "{k["aws_secret_access_key"]}"'),
        ("SS003", f'GITHUB_TOKEN={k["github_token"]}'),
        ("SS004", f'token: {k["github_pat"]}'),
        ("SS005", f'slack = "{k["slack_token"]}"'),
        ("SS006", f'stripe.api_key = "{k["stripe_live"]}"'),
        ("SS007", f'STRIPE_TEST = "{k["stripe_test"]}"'),
        ("SS008", f'const mapsKey = "{k["google_api"]}";'),
        ("SS009", k["private_key_header"]),
        ("SS010", f'Authorization: Bearer {k["jwt"]}'),
        ("SS011", f'DATABASE_URL=postgres://app:{k["db_password"]}@db.internal:5432/app'),
        ("SS012", f'db_password = "{k["db_password"]}"'),
        ("SS013", f'SENDGRID = "{k["sendgrid"]}"'),
        ("SS014", f'twilio_key_sid = "{k["twilio_sid"]}"'),
        ("SS015", f'DB_PASSWORD={k["env_password"]}'),
        ("SS100", f'session_signing = "{k["generic_secret"]}"'),
    ]


def benign_high_entropy_lines() -> list[str]:
    """Lines with high-entropy but NON-secret values that must NOT raise active findings (T2)."""
    return [
        'request_id = "3f2b8c1e-9a4d-4e6f-b1c2-7d8e9f0a1b2c"',
        'commit = "9fceb02d0ae598e95dc970b74767f19372d61af8"',
        '"integrity": "sha512-3QkxuOg1hdn1Np8cI0HgkNfq8vzj4pBz7Rk9wE2mXc6YtVZ5aLrUoTeWsHbJdFgK=="',
        'checksum: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        'color = "#a1b2c3"',
        'import { AbstractSingletonProxyFactoryBean } from "spring-like";',
        'const route = "/api/v2/users/profile/settings/notifications";',
        'api_key = os.environ["STRIPE_API_KEY"]',
        'password = "changeme123"',
        'AWS_SECRET_ACCESS_KEY="<your-secret-here>"',
        'img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"',
        'etag: "W/5f2c3a9b7e1d4f8a6c0b2e9d"',
        'font_hash = "Kq9ZpL2vXc7RtY4mNb8WsE3dGf6H"',
        'token = getenv("TOKEN")',
        'secret_name: billing-app-secret-v2',
        'token_url: https://auth.example.invalid/oauth2/token',
    ]
