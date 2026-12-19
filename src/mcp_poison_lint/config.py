"""Loading and applying `.mcp-lint.toml` / `.mcp-lint.json` configuration."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from . import REPO_URL
from .models import Finding, Severity

CONFIG_FILENAMES = (".mcp-lint.toml", ".mcp-lint.json")

# Hosts that are routinely contacted by legitimate skills/servers. Subdomains included.
DEFAULT_ALLOWED_DOMAINS = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "example.com",
    "example.org",
    "example.net",
    "github.com",
    "api.github.com",
    "pypi.org",
    "registry.npmjs.org",
    "api.anthropic.com",
    "api.openai.com",
)

KNOWN_KEYS = {"fail_on", "min_severity", "exclude", "disable", "ignore", "allowlist", "max_file_size"}
ALLOWLIST_KEYS = {"domains", "use_defaults"}

TEMPLATE = f"""\
# mcp-poison-lint configuration ({REPO_URL}#configuration)
#
# Files that are scanned are untrusted, so suppressions live here and never inline.

# Exit with code 1 when a finding at or above this severity remains.
# One of: low, medium, high, critical
fail_on = "high"

# Findings below this severity are dropped from the report.
min_severity = "low"

# Globs relative to the scanned directory that are never scanned.
exclude = [
  # "tests/fixtures/**",
]

# Rule ids disabled everywhere. Globs work, e.g. "MPL-ENC-*".
disable = []

[allowlist]
# Outbound domains you trust (subdomains included). Network calls that only
# target these hosts are not treated as egress.
domains = [
  # "internal.example.com",
]
# Set to false to drop the built-in list (github.com, pypi.org, localhost, ...).
use_defaults = true

# Silence one rule for specific paths. Repeat the block as needed.
# [[ignore]]
# rule = "MPL-PRV-006"
# paths = ["servers/legacy/*.json"]
# reason = "Versions are pinned by the lockfile in servers/legacy"
"""


class ConfigError(Exception):
    """Raised for unreadable or invalid configuration files."""


def path_matches(relpath: str, pattern: str) -> bool:
    """Glob match on posix-style relative paths. A bare directory matches everything below it."""
    rel = relpath.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    pat = pattern.replace("\\", "/").strip()
    if pat.startswith("./"):
        pat = pat[2:]
    if not pat:
        return False
    if fnmatchcase(rel, pat):
        return True
    if pat.endswith("/**") and (rel == pat[:-3] or fnmatchcase(rel, pat[:-3])):
        return True
    if not any(c in pat for c in "*?["):
        base = pat.rstrip("/")
        return rel == base or rel.startswith(base + "/")
    return False


@dataclass
class IgnoreEntry:
    rule: str
    paths: list[str] = field(default_factory=list)
    reason: str = ""

    def matches(self, finding: Finding) -> bool:
        if not fnmatchcase(finding.rule_id.upper(), self.rule.upper()):
            return False
        return not self.paths or any(path_matches(finding.file, p) for p in self.paths)


@dataclass
class Config:
    fail_on: Severity = Severity.HIGH
    min_severity: Severity = Severity.LOW
    exclude: list[str] = field(default_factory=list)
    ignore: list[IgnoreEntry] = field(default_factory=list)
    allow_domains: list[str] = field(default_factory=list)
    use_default_domains: bool = True
    max_file_size: int = 2_000_000
    source: Path | None = None

    @property
    def domains(self) -> list[str]:
        base = list(DEFAULT_ALLOWED_DOMAINS) if self.use_default_domains else []
        return base + [d.lower().strip().lstrip(".") for d in self.allow_domains if d.strip()]

    def is_excluded(self, relpath: str) -> bool:
        return any(path_matches(relpath, p) for p in self.exclude)

    def is_ignored(self, finding: Finding) -> bool:
        return any(entry.matches(finding) for entry in self.ignore)

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_mapping(cls, data: dict[str, Any], source: Path | None = None) -> Config:
        where = str(source) if source else "config"
        if not isinstance(data, dict):
            raise ConfigError(f"{where}: top level must be a table/object")
        unknown = sorted(set(data) - KNOWN_KEYS)
        if unknown:
            raise ConfigError(f"{where}: unknown key(s): {', '.join(unknown)}")
        try:
            fail_on = Severity.parse(data.get("fail_on", "high"))
            min_sev = Severity.parse(data.get("min_severity", "low"))
        except ValueError as exc:
            raise ConfigError(f"{where}: {exc}") from None

        ignore = [IgnoreEntry(rule=r) for r in _str_list(data.get("disable", []), "disable", where)]
        raw_ignore = data.get("ignore", [])
        if not isinstance(raw_ignore, list):
            raise ConfigError(f"{where}: 'ignore' must be a list of tables")
        for i, entry in enumerate(raw_ignore):
            if not isinstance(entry, dict) or not isinstance(entry.get("rule"), str):
                raise ConfigError(f"{where}: ignore[{i}] needs a string 'rule'")
            extra = set(entry) - {"rule", "paths", "path", "reason"}
            if extra:
                raise ConfigError(f"{where}: ignore[{i}] has unknown key(s): {', '.join(sorted(extra))}")
            paths = _str_list(entry.get("paths", []), f"ignore[{i}].paths", where)
            if isinstance(entry.get("path"), str):
                paths.append(entry["path"])
            ignore.append(IgnoreEntry(entry["rule"], paths, str(entry.get("reason", ""))))

        allow = data.get("allowlist", {})
        if not isinstance(allow, dict):
            raise ConfigError(f"{where}: 'allowlist' must be a table/object")
        extra = set(allow) - ALLOWLIST_KEYS
        if extra:
            raise ConfigError(f"{where}: allowlist has unknown key(s): {', '.join(sorted(extra))}")
        use_defaults = allow.get("use_defaults", True)
        if not isinstance(use_defaults, bool):
            raise ConfigError(f"{where}: allowlist.use_defaults must be true/false")

        max_size = data.get("max_file_size", 2_000_000)
        if not isinstance(max_size, int) or max_size <= 0:
            raise ConfigError(f"{where}: max_file_size must be a positive integer")

        return cls(
            fail_on=fail_on,
            min_severity=min_sev,
            exclude=_str_list(data.get("exclude", []), "exclude", where),
            ignore=ignore,
            allow_domains=_str_list(allow.get("domains", []), "allowlist.domains", where),
            use_default_domains=use_defaults,
            max_file_size=max_size,
            source=source,
        )

    @classmethod
    def load(cls, path: Path) -> Config:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ConfigError(f"cannot read config {path}: {exc.strerror or exc}") from None
        try:
            if path.suffix.lower() == ".json":
                data = json.loads(raw.decode("utf-8-sig"))
            else:
                data = tomllib.loads(raw.decode("utf-8-sig"))
        except (ValueError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"invalid config {path}: {exc}") from None
        return cls.from_mapping(data, source=path)

    @staticmethod
    def find(root: Path) -> Path | None:
        """Path of the first config file directly in ``root`` (not loaded: it may be untrusted)."""
        for name in CONFIG_FILENAMES:
            candidate = root / name
            if candidate.is_file():
                return candidate
        return None


def _str_list(value: Any, key: str, where: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: '{key}' must be a list of strings")
    return list(value)
