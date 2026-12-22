"""Rule framework: hits, scan context, evidence helpers and the two rule flavours."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from ..document import Document
from ..models import Confidence, Finding, Severity

# Scopes a rule can be limited to.
ANY, MARKDOWN, STRUCTURED = "any", "markdown", "structured"


@dataclass
class Hit:
    """Raw match produced by a rule, before correlation turns it into a Finding."""

    rule: Rule
    line: int
    column: int
    evidence: str
    severity: Severity
    confidence: Confidence
    tags: frozenset[str]
    title: str
    notes: list[str] = field(default_factory=list)


class ScanContext:
    """Per-scan settings that rules may consult (allowlisted domains, ...)."""

    def __init__(self, allow_domains: Iterable[str] = (), pins: bool = False) -> None:
        self.pins = pins  # also collect what `mcp-lint pin` / `scan --lock` need
        self.allow_domains = tuple(d.lower().strip().lstrip(".") for d in allow_domains if d.strip())

    def is_allowed_host(self, host: str) -> bool:
        host = host.lower().strip().rstrip(".").strip("[]")
        return any(host == d or host.endswith("." + d) for d in self.allow_domains)


def visible(text: str) -> str:
    """Make invisible / control characters explicit so evidence can be reviewed safely."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            j = i
            while j < n and 0xE0000 <= ord(text[j]) <= 0xE007F:
                j += 1
            out.append(f"<TAG-CHARS x{j - i}>")
            i = j
            continue
        if ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch) in ("Cf", "Cc", "Co", "Cs") or ch in "\u2028\u2029":
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def snippet(line: str, column: int = 1, width: int = 160) -> str:
    """A single, length-limited, invisible-safe line of evidence centred near ``column``."""
    line = line.rstrip("\r")
    if len(line) > width:
        start = max(0, column - 1 - width // 4)
        piece = line[start : start + width]
        line = ("..." if start else "") + piece + ("..." if start + width < len(line) else "")
    return visible(line).strip()


class Rule:
    def __init__(
        self,
        *,
        id: str,  # noqa: A002 - mirrors the public field name
        title: str,
        category: str,
        severity: Severity,
        confidence: Confidence,
        remediation: str,
        description: str = "",
        tags: Iterable[str] = (),
        signal_only: bool = False,
        scope: str = ANY,
    ) -> None:
        self.id = id
        self.title = title
        self.category = category
        self.severity = severity
        self.confidence = confidence
        self.remediation = remediation
        self.description = description or title
        self.tags = frozenset(tags)
        self.signal_only = signal_only
        self.scope = scope

    def __repr__(self) -> str:
        return f"<Rule {self.id}>"

    def applies(self, doc: Document) -> bool:
        if self.scope == MARKDOWN:
            return doc.is_markdown
        if self.scope == STRUCTURED:
            return doc.is_structured or doc.data is not None
        return True

    def check(self, doc: Document, ctx: ScanContext) -> Iterable[Hit]:
        raise NotImplementedError

    def make_hit(
        self,
        doc: Document,
        line: int,
        column: int = 1,
        *,
        evidence: str | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        tags: Iterable[str] | None = None,
        title: str | None = None,
        notes: Iterable[str] | None = None,
    ) -> Hit:
        # Evidence may embed raw values from the scanned file (server names, argv, URLs).
        # visible() is idempotent, so already-safe snippets are unchanged; control characters
        # such as ESC can never reach a terminal or report through a finding.
        return Hit(
            rule=self,
            line=line,
            column=column,
            evidence=visible(evidence) if evidence is not None else snippet(doc.line_text(line), column),
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            tags=frozenset(tags) if tags is not None else self.tags,
            title=visible(title or self.title),
            notes=[visible(n) for n in notes or ()],
        )


class ReportedRule(Rule):
    """Registered like any rule (list, explain, disable), but reported by the engine, not by matching a file."""

    def applies(self, doc: Document) -> bool:
        return False

    def check(self, doc: Document, ctx: ScanContext) -> Iterable[Hit]:
        return ()

    def finding(
        self,
        file: str,
        line: int,
        evidence: str,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        context: Iterable[str] = (),
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            file=file,
            line=line,
            evidence=visible(evidence),
            remediation=self.remediation,
            category=self.category,
            context=list(context),
        )


Filter = Callable[[re.Match[str], Document, ScanContext, int], "bool | dict[str, Any] | None"]


class RegexRule(Rule):
    """Reports the first match per line for any of ``patterns``."""

    def __init__(self, *, patterns: Iterable[str], flags: int = re.IGNORECASE, filter: Filter | None = None, **kw: Any) -> None:  # noqa: A002
        super().__init__(**kw)
        self.regexes = [re.compile(p, flags | re.MULTILINE) for p in patterns]
        self.filter = filter

    def check(self, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
        seen: set[int] = set()
        for rx in self.regexes:
            for m in rx.finditer(doc.text):
                line, col = doc.position(m.start())
                if line in seen:
                    continue
                extra: dict[str, Any] = {}
                if self.filter is not None:
                    res = self.filter(m, doc, ctx, line)
                    if not res:
                        continue
                    if isinstance(res, dict):
                        extra = res
                seen.add(line)
                yield self.make_hit(doc, line, col, **extra)


class FuncRule(Rule):
    """Rule backed by a function ``func(rule, doc, ctx) -> Iterable[Hit]``."""

    def __init__(self, *, func: Callable[[FuncRule, Document, ScanContext], Iterable[Hit]], **kw: Any) -> None:
        super().__init__(**kw)
        self.func = func

    def check(self, doc: Document, ctx: ScanContext) -> Iterable[Hit]:
        return self.func(self, doc, ctx)
