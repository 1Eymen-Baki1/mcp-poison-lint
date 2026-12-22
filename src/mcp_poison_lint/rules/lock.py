"""Rules behind ``scan --lock``. They match nothing themselves: ``mcp_poison_lint.lock`` reports them."""

from __future__ import annotations

from ..models import Confidence as C
from ..models import Severity as S
from .base import ReportedRule

CAT = "supply-chain"

CHANGED = ReportedRule(
    id="MPL-CHG-001",
    title="Approved definition changed",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    description="A tool, server entry, skill or prompt differs from the version recorded with `mcp-lint pin` "
    "(a \"rug pull\" when the new version is poisoned). Reported only with `--lock`.",
    remediation="Review the change as if you were installing it for the first time. If it is fine, run "
    "`mcp-lint pin --force` to approve the new version.",
)

UNPINNED = ReportedRule(
    id="MPL-CHG-002",
    title="Definition was never approved",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    description="A tool, server entry or file is not in the lock file, so it was added after the last review. "
    "Reported only with `--lock`.",
    remediation="Review the new item, then run `mcp-lint pin --force` to approve it.",
)

RULES = [CHANGED, UNPINNED]
