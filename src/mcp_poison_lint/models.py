"""Core data model: severities, confidence levels, findings and scan reports."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from . import __version__


class _Ordered(str, Enum):
    """String enum whose members compare by declaration order (low -> high)."""

    @property
    def rank(self) -> int:
        return list(type(self)).index(self)

    @property
    def label(self) -> str:
        return self.value.upper()

    def _cmp(self, other: object) -> int | None:
        if not isinstance(other, type(self)):
            return None
        return self.rank - other.rank

    def __lt__(self, other: object) -> bool:
        r = self._cmp(other)
        return NotImplemented if r is None else r < 0

    def __le__(self, other: object) -> bool:
        r = self._cmp(other)
        return NotImplemented if r is None else r <= 0

    def __gt__(self, other: object) -> bool:
        r = self._cmp(other)
        return NotImplemented if r is None else r > 0

    def __ge__(self, other: object) -> bool:
        r = self._cmp(other)
        return NotImplemented if r is None else r >= 0

    __hash__ = str.__hash__

    @classmethod
    def parse(cls, value: str | _Ordered) -> Any:
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            choices = ", ".join(m.value for m in cls)
            raise ValueError(
                f"invalid {cls.__name__.lower()} {value!r} (expected one of: {choices})"
            ) from None


class Severity(_Ordered):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(_Ordered):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class Finding:
    """A single issue found in a scanned file."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    evidence: str
    remediation: str
    column: int = 1
    category: str = "general"
    context: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        """Stable id used by baselines. Ignores line numbers so edits above a finding don't break it."""
        norm = " ".join(self.evidence.split()).lower()
        raw = f"{self.rule_id}|{self.file}|{norm}".encode("utf-8", "surrogatepass")
        return hashlib.sha256(raw).hexdigest()[:24]

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "context": list(self.context),
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanReport:
    """Result of scanning one target (file or directory)."""

    target: str
    files_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    suppressed: int = 0
    baselined: int = 0
    fail_on: Severity = Severity.HIGH
    errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    version: str = __version__

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in reversed(Severity)}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def exceeds(self, threshold: Severity | None = None) -> bool:
        threshold = threshold or self.fail_on
        return any(f.severity >= threshold for f in self.findings)

    @property
    def passed(self) -> bool:
        return not self.exceeds()

    def to_dict(self) -> dict[str, Any]:
        top = self.max_severity
        return {
            "tool": {"name": "mcp-poison-lint", "version": self.version},
            "target": self.target,
            "fail_on": self.fail_on.value,
            "passed": self.passed,
            "summary": {
                "files_scanned": len(self.files_scanned),
                "findings": len(self.findings),
                "by_severity": self.counts(),
                "max_severity": top.value if top else None,
                "suppressed": self.suppressed,
                "baselined": self.baselined,
                "skipped": len(self.skipped),
            },
            "files": list(self.files_scanned),
            "findings": [f.to_dict() for f in self.findings],
            "skipped": list(self.skipped),
            "errors": list(self.errors),
        }
