"""The rule behind cross-file correlation. It matches nothing itself: ``mcp_poison_lint.crossfile`` reports it."""

from __future__ import annotations

from collections.abc import Iterable

from ..document import Document
from ..models import Confidence, Finding, Severity
from .base import Hit, Rule, ScanContext


class CrossFileRule(Rule):
    def applies(self, doc: Document) -> bool:
        return False

    def check(self, doc: Document, ctx: ScanContext) -> Iterable[Hit]:
        return ()

    def finding(self, file: str, line: int, evidence: str, severity: Severity, confidence: Confidence, context: list[str]) -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=severity,
            confidence=confidence,
            file=file,
            line=line,
            evidence=evidence,
            remediation=self.remediation,
            category=self.category,
            context=context,
        )


SPLIT_ATTACK = CrossFileRule(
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
