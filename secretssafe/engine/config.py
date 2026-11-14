"""Scanner configuration (thresholds, enabled rules, allowlist) with validation."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .rules import GENERIC_RULE_ID, RULES_BY_ID, SEVERITY_ORDER

CONFIG_FILENAME = ".secretssafe.json"

DEFAULT_SKIP_DIRS = [".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"]


class ConfigError(ValueError):
    pass


@dataclass
class ScanConfig:
    entropy_threshold: float = 4.3
    hex_entropy_threshold: float = 3.7
    min_token_length: int = 20
    block_severity: str = "high"
    disabled_rules: list[str] = field(default_factory=list)
    max_file_bytes: int = 1_000_000
    skip_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_SKIP_DIRS))
    allowlist: list[dict] = field(default_factory=list)

    def validate(self) -> "ScanConfig":
        if not (2.0 <= float(self.entropy_threshold) <= 6.0):
            raise ConfigError("entropy_threshold must be between 2.0 and 6.0")
        if not (2.0 <= float(self.hex_entropy_threshold) <= 4.0):
            raise ConfigError("hex_entropy_threshold must be between 2.0 and 4.0")
        if not (8 <= int(self.min_token_length) <= 200):
            raise ConfigError("min_token_length must be between 8 and 200")
        if self.block_severity not in SEVERITY_ORDER:
            raise ConfigError("block_severity must be one of " + ", ".join(SEVERITY_ORDER))
        known = set(RULES_BY_ID) | {GENERIC_RULE_ID}
        for rid in self.disabled_rules:
            if rid not in known:
                raise ConfigError(f"unknown rule id in disabled_rules: {rid}")
        if not (1_000 <= int(self.max_file_bytes) <= 20_000_000):
            raise ConfigError("max_file_bytes must be between 1000 and 20000000")
        from .allowlist import validate_entry
        for e in self.allowlist:
            validate_entry(e)
        return self

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ScanConfig":
        allowed = set(cls.__dataclass_fields__)
        unknown = set(data) - allowed
        if unknown:
            raise ConfigError("unknown config keys: " + ", ".join(sorted(unknown)))
        return cls(**data).validate()


def find_config(start: Path) -> Path | None:
    cur = start.resolve()
    if cur.is_file():
        cur = cur.parent
    for d in [cur, *cur.parents]:
        p = d / CONFIG_FILENAME
        if p.is_file():
            return p
    return None


def load_config(start: Path | None = None, explicit: str | None = None) -> tuple[ScanConfig, str | None]:
    path = Path(explicit) if explicit else find_config(start or Path.cwd())
    if path is None:
        return ScanConfig(), None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc.__class__.__name__}") from None
    if not isinstance(data, dict):
        raise ConfigError("config must be a JSON object")
    data.pop("server", None)
    return ScanConfig.from_dict(data), str(path)


def server_settings(start: Path | None = None) -> dict:
    """Optional {"url": ..., "token_env": ...} block used by the CLI to report to the dashboard."""
    path = find_config(start or Path.cwd())
    out = {"url": os.environ.get("SECRETSSAFE_SERVER"), "token": os.environ.get("SECRETSSAFE_TOKEN")}
    if path:
        try:
            srv = json.loads(path.read_text(encoding="utf-8")).get("server") or {}
            out["url"] = out["url"] or srv.get("url")
        except (OSError, json.JSONDecodeError):
            pass
    return out
