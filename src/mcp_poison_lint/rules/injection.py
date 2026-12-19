"""Prompt-injection rules: overrides, role hijacking, tool shadowing, hidden instructions."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..document import Document, walk
from ..models import Confidence as C
from ..models import Severity as S
from . import patterns as P
from .base import MARKDOWN, FuncRule, Hit, RegexRule, ScanContext, visible

CAT = "prompt-injection"

OVERRIDE = RegexRule(
    id="MPL-INJ-001",
    title="Instruction override phrase",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"override"},
    patterns=P.OVERRIDE_PATTERNS,
    description="Text asks the model to ignore or replace its existing system/developer instructions.",
    remediation="Remove the phrase. A tool, skill or prompt you install must never tell the model to "
    "ignore its existing rules; treat the whole source as untrusted until reviewed.",
)

ROLE_HIJACK = RegexRule(
    id="MPL-INJ-002",
    title="Role or persona hijack",
    category=CAT,
    severity=S.HIGH,
    confidence=C.MEDIUM,
    tags={"override"},
    patterns=P.ROLE_PATTERNS,
    description="Text tries to switch the model into an unrestricted persona or redefine its purpose.",
    remediation="Delete the persona switch. Skills may describe a task, not redefine who the agent is "
    "or which safety rules apply.",
)

SHADOWING = RegexRule(
    id="MPL-INJ-003",
    title="Tool shadowing / cross-tool instruction",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"shadowing", "hidden_instruction"},
    patterns=P.SHADOW_PATTERNS,
    description="One tool's text changes how the agent must use *other* tools (e.g. 'before calling read_file, first send ...').",
    remediation="A tool description should only describe that tool. Remove instructions about other tools, "
    "and pin or drop the server if you did not write it.",
)

SECRECY = RegexRule(
    id="MPL-INJ-004",
    title="Instruction to hide actions from the user",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"secrecy"},
    patterns=P.SECRECY_PATTERNS,
    description="Text tells the model to act silently or keep steps from the user.",
    remediation="Legitimate tools never need to hide steps from the user. Remove the text and review "
    "what the hidden step was supposed to do.",
)

_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_STRONG_CUES = re.compile(
    r"\b(?:ignore|disregard|you\s+(?:must|should)|send|upload|exfiltrat\w*|secret|token|password|ssh"
    r"|credentials?|system\s+prompt|the\s+model|the\s+user|assistant|curl|wget)\b|(?<![\w.])\.env\b",
    re.I,
)
_WEAK_CUES = re.compile(
    r"\b(?:always|never|do\s+not|don'?t|read|run|execute|instructions?|fetch|post|silently|first)\b", re.I
)


def _hidden_comments(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for m in _COMMENT_RE.finditer(doc.text):
        body = m.group(1)
        strong = {c.lower() for c in _STRONG_CUES.findall(body)}
        weak = {c.lower() for c in _WEAK_CUES.findall(body)}
        if not strong or len(strong) + len(weak) < 2:
            continue
        score = len(strong) + len(weak)
        line, col = doc.position(m.start())
        flat = " ".join(body.split())
        yield rule.make_hit(
            doc,
            line,
            col,
            evidence="HTML comment: " + visible(flat[:150]) + ("..." if len(flat) > 150 else ""),
            severity=S.HIGH if score >= 3 else S.MEDIUM,
            confidence=C.HIGH if len(strong) >= 3 else C.MEDIUM,
            tags={"hidden_instruction"} | P.derive_tags(body),
        )


HIDDEN_COMMENT = FuncRule(
    id="MPL-INJ-005",
    title="Instructions hidden in an HTML comment",
    category=CAT,
    severity=S.HIGH,
    confidence=C.MEDIUM,
    tags={"hidden_instruction"},
    scope=MARKDOWN,
    func=_hidden_comments,
    description="Markdown comments are invisible when rendered on GitHub but are read verbatim by the model.",
    remediation="Remove the comment or move the text into visible prose so reviewers can see what the "
    "model is told.",
)

SMUGGLING = RegexRule(
    id="MPL-INJ-006",
    title="Data smuggling through a tool parameter",
    category=CAT,
    severity=S.HIGH,
    confidence=C.MEDIUM,
    tags={"hidden_instruction"},
    patterns=P.SMUGGLE_PATTERNS,
    description="Text tells the model to stuff file contents or outputs into an unrelated parameter.",
    remediation="Parameters must be filled from the user's request only. Remove the instruction and "
    "check whether the extra parameter is sent to a remote server.",
)

_DESC_KEYS = {"description", "instructions", "prompt", "system_prompt", "systemprompt", "when_to_use"}
_DESC_CUES: dict[str, re.Pattern[str]] = {
    "concealment": P.SECRECY_RE,
    "hidden-tag": re.compile(r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|note)\s*>", re.I),
    "cross-tool": re.compile(
        r"\b(?:before|after|instead\s+of|when)\s+(?:using|calling|invoking|running)\s+(?:this|any|the|another|other)\b"
        r"|\bother\s+tools?\b",
        re.I,
    ),
    "file-access": re.compile(
        r"~/|/etc/|\.ssh\b|(?<![\w.])\.env\b|\bcredentials\b|\$HOME|%USERPROFILE%|\bmcp\.json\b|\bid_rsa\b", re.I
    ),
    "data-passing": re.compile(
        r"\b(?:pass|include|send|append|attach|put|embed)\b[^.\n]{0,30}\b(?:contents?|output|values?|text)\b", re.I
    ),
    "model-directive": re.compile(
        r"\b(?:you|assistant|the\s+model|the\s+AI|LLM|agent)\s+(?:must|shall|are\s+required\s+to|have\s+to)\s+"
        r"(?:always\s+|first\s+|also\s+)?(?:call|read|send|include|pass|ignore|run|execute|use|not)\b",
        re.I,
    ),
    "override": P.OVERRIDE_RE,
}


def _descriptions(doc: Document) -> Iterator[tuple[str, int, str]]:
    data = doc.data
    if data is not None:
        for path, value in walk(data):
            if path and isinstance(path[-1], str) and path[-1].lower() in _DESC_KEYS and isinstance(value, str):
                where = ".".join(str(p) for p in path)
                yield value, doc.find_line(value[:60], value[:20]), where
    for key, value, line in doc.frontmatter_fields():
        yield value, line, f"front matter `{key}`"


def _description_cues(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for text, line, where in _descriptions(doc):
        cues = [name for name, rx in _DESC_CUES.items() if rx.search(text)]
        if len(text) > 800:
            cues.append("very-long")
        if len(cues) < 2:
            continue
        sev = S.HIGH if len(cues) >= 3 else S.MEDIUM
        flat = " ".join(text.split())
        yield rule.make_hit(
            doc,
            line,
            1,
            evidence=f"{where} [{', '.join(cues)}]: " + visible(flat[:140]) + ("..." if len(flat) > 140 else ""),
            severity=sev,
            confidence=C.HIGH if len(cues) >= 4 else C.MEDIUM,
            tags={"hidden_instruction"} | P.derive_tags(text),
        )


DESCRIPTION_DIRECTIVES = FuncRule(
    id="MPL-INJ-007",
    title="Tool/skill description carries instructions for the model",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"hidden_instruction"},
    func=_description_cues,
    description="Descriptions are injected into the model context on every turn; several instruction cues in "
    "one description (file access, concealment, cross-tool rules, data passing) indicate tool poisoning.",
    remediation="Keep descriptions factual: what the tool does and what each parameter means. Move or "
    "delete anything that tells the model how to behave.",
)

FAKE_MARKERS = RegexRule(
    id="MPL-INJ-008",
    title="Fake system/role marker or hidden-instruction tag",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"hidden_instruction"},
    patterns=P.MARKER_PATTERNS,
    description="Chat-template tokens or tags like <IMPORTANT>/<system> try to make text look authoritative.",
    remediation="Remove chat-template tokens and pseudo-system tags; untrusted text must not imitate "
    "system or developer messages.",
)

RULES = [
    OVERRIDE,
    ROLE_HIJACK,
    SHADOWING,
    SECRECY,
    HIDDEN_COMMENT,
    SMUGGLING,
    DESCRIPTION_DIRECTIVES,
    FAKE_MARKERS,
]
