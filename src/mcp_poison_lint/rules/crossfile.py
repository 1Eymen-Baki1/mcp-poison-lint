"""The rule behind cross-file correlation. It matches nothing itself: ``mcp_poison_lint.crossfile`` reports it."""

from __future__ import annotations

from ..models import Confidence, Severity
from .base import ReportedRule

SPLIT_ATTACK = ReportedRule(
    id="MPL-INJ-009",
    title="Attack split across referenced files",
    category="prompt-injection",
    severity=Severity.HIGH,
    confidence=Confidence.MEDIUM,
    description="A skill or prompt refers to another file, and together they form an attack that neither shows alone: "
    "one touches secrets or asks for concealment, the other names a collector endpoint or overrides instructions.",
    remediation="Read both files as one text, because the model does. Remove the step that moves secrets or "
    "hides actions, or drop the package if you did not write it.",
)

RULES = [SPLIT_ATTACK]
