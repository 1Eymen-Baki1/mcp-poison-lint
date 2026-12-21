"""Obfuscation rules: invisible characters, bidi overrides, Unicode tag smuggling, homoglyphs, encoded payloads."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterator

from ..document import Document
from ..models import Confidence as C
from ..models import Severity as S
from . import patterns as P
from .base import FuncRule, Hit, ScanContext, snippet, visible

CAT = "obfuscation"

_ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u180e]")
_ZERO_WIDTH_ESC_RE = re.compile(r"\\u(?:200[bBcCdD]|2060|[fF][eE][fF][fF]|180[eE])")
_BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
_BIDI_ESC_RE = re.compile(r"\\u(?:202[a-eA-E]|206[6-9])")
_TAG_RE = re.compile("[\U000e0000-\U000e007f]+")
_TAG_ESC_RE = re.compile(r"(?:\\u[dD][bB]40\\u[dD][cC][0-7][0-9a-fA-F]|\\U000[eE]00[0-7][0-9a-fA-F])+")


def _is_emojiish(ch: str) -> bool:
    return unicodedata.category(ch) == "So" or ord(ch) >= 0x1F000


def _benign_joiner(text: str, i: int) -> bool:
    """ZWJ inside emoji sequences and ZWNJ inside Persian/Indic words are legitimate."""
    ch = text[i]
    prev_i = i - 1
    if prev_i >= 0 and (text[prev_i] == "\ufe0f" or 0x1F3FB <= ord(text[prev_i]) <= 0x1F3FF):
        prev_i -= 1
    if prev_i < 0 or i + 1 >= len(text):
        return False
    prev, nxt = text[prev_i], text[i + 1]
    if ch == "\u200d":
        return _is_emojiish(prev) and _is_emojiish(nxt)
    if ch == "\u200c":
        return all(unicodedata.category(c).startswith(("L", "M")) and ord(c) > 0x0590 for c in (prev, nxt))
    return False


def _per_line(doc: Document, rx: re.Pattern[str], skip=None) -> dict[int, tuple[int, int]]:
    """line -> (first column, count) for matches of rx."""
    hits: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    for m in rx.finditer(doc.text):
        if skip and skip(m):
            continue
        line, col = doc.position(m.start())
        entry = hits[line]
        if entry[1] == 0:
            entry[0] = col
        entry[1] += 1
    return {k: (v[0], v[1]) for k, v in hits.items()}


def _zero_width(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    def skip(m: re.Match[str]) -> bool:
        if m.group(0) == "\ufeff" and m.start() == 0:
            return True  # UTF-8 BOM
        return _benign_joiner(doc.text, m.start())

    found = _per_line(doc, _ZERO_WIDTH_RE, skip)
    if doc.is_structured:
        for line, (col, n) in _per_line(doc, _ZERO_WIDTH_ESC_RE).items():
            found.setdefault(line, (col, n))
    for line, (col, n) in sorted(found.items()):
        yield rule.make_hit(doc, line, col, evidence=f"{n} invisible char(s): " + snippet(doc.line_text(line), col))


ZERO_WIDTH = FuncRule(
    id="MPL-ENC-001",
    title="Zero-width / invisible characters",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"invisible"},
    func=_zero_width,
    description="U+200B/U+200C/U+200D/U+2060/U+FEFF hide text from reviewers and break keyword filters.",
    remediation="Delete the characters (turn on your editor's 'render control characters' to see them) and "
    "re-review the surrounding text; invisible characters have no place in prompts or tool metadata.",
)


def _bidi(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    found = _per_line(doc, _BIDI_RE)
    if doc.is_structured:
        for line, val in _per_line(doc, _BIDI_ESC_RE).items():
            found.setdefault(line, val)
    for line, (col, n) in sorted(found.items()):
        yield rule.make_hit(doc, line, col, evidence=f"{n} bidi control char(s): " + snippet(doc.line_text(line), col))


BIDI = FuncRule(
    id="MPL-ENC-002",
    title="Bidirectional override characters (Trojan Source)",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"invisible"},
    func=_bidi,
    description="RLO/LRO/isolate characters make text render in a different order than the model reads it.",
    remediation="Remove U+202A-U+202E and U+2066-U+2069 characters and review the logical text order.",
)


def _decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0x20 <= ord(c) - 0xE0000 < 0x7F)


def _decode_tag_escapes(run: str) -> str:
    out = []
    for m in re.finditer(r"\\u[dD][cC]([0-7][0-9a-fA-F])|\\U000[eE]00([0-7][0-9a-fA-F])", run):
        cp = int(m.group(1) or m.group(2), 16)
        if 0x20 <= cp < 0x7F:
            out.append(chr(cp))
    return "".join(out)


def _unicode_tags(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    sources = [(m, _decode_tags(m.group(0))) for m in _TAG_RE.finditer(doc.text)]
    if doc.is_structured:
        sources += [(m, _decode_tag_escapes(m.group(0))) for m in _TAG_ESC_RE.finditer(doc.text)]
    for m, decoded in sources:
        start = m.start()
        # Emoji subdivision flags (England, Scotland, Wales) legitimately use a few tag characters.
        if start > 0 and doc.text[start - 1] == "\U0001f3f4" and len(m.group(0)) <= 8:
            continue
        line, col = doc.position(start)
        if line in seen:
            continue
        seen.add(line)
        tags = {"invisible", "hidden_instruction"} | P.derive_tags(decoded)
        yield rule.make_hit(
            doc,
            line,
            col,
            evidence=f'hidden text "{visible(decoded[:140])}" decoded from {len(m.group(0))} Unicode tag char(s)',
            tags=tags,
        )


UNICODE_TAGS = FuncRule(
    id="MPL-ENC-003",
    title="ASCII smuggling via Unicode tag characters",
    category=CAT,
    severity=S.CRITICAL,
    confidence=C.HIGH,
    tags={"invisible", "hidden_instruction"},
    func=_unicode_tags,
    description="Characters U+E0000-U+E007F are invisible in every editor but many models read them as ASCII.",
    remediation="Delete the tag characters. The decoded text shown in the evidence is what the model would "
    "have read; treat the source as malicious.",
)

_WORD_RE = re.compile(r"[^\W\d_]{2,}")


def _script(ch: str) -> str:
    if ch.isascii():
        return "LATIN" if ch.isalpha() else ""
    name = unicodedata.name(ch, "")
    for script in ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "LATIN"):
        if name.startswith(script):
            return script
    if name.startswith(("FULLWIDTH LATIN", "MATHEMATICAL")):
        return "LATIN-LOOKALIKE"
    return "OTHER"


def _homoglyphs(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for idx, line in enumerate(doc.lines, start=1):
        if line.isascii() and "xn--" not in line:
            continue
        for m in _WORD_RE.finditer(line):
            scripts = {_script(c) for c in m.group(0)} - {""}
            if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "LATIN-LOOKALIKE"}:
                odd = ", ".join(
                    f"{c} U+{ord(c):04X} {unicodedata.name(c, '?')}" for c in m.group(0) if _script(c) not in ("LATIN", "")
                )
                yield rule.make_hit(
                    doc, idx, m.start() + 1, evidence=f'mixed-script word "{m.group(0)}" ({odd[:120]})'
                )
                break
        else:
            for host in P.hosts_in(line):
                if host.startswith("xn--") or ".xn--" in host or not host.isascii():
                    yield rule.make_hit(doc, idx, 1, evidence=f"internationalised (punycode) host: {host}")
                    break


HOMOGLYPH = FuncRule(
    id="MPL-ENC-004",
    title="Homoglyph / mixed-script spoofing",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"obfuscation"},
    func=_homoglyphs,
    description="Latin words containing Cyrillic/Greek look-alikes (or punycode hosts) evade keyword review "
    "and impersonate tool or domain names.",
    remediation="Retype the word using a single script and verify every domain against its punycode form.",
)

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_SUSPICIOUS_DECODED = re.compile(
    r"curl|wget|https?://|\bignore\b|instruction|\.ssh|(?<![\w.])\.env\b|/bin/|\bbash\b|\bsh\b|\beval\b|\bexec\b"
    r"|token|secret|password|powershell|base64|\bnc\s|rm\s+-rf|system prompt|\bsend\b|\bupload\b",
    re.I,
)


def _as_text(raw: bytes) -> str | None:
    if len(raw) < 12:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return text if printable / len(text) >= 0.95 else None


def _try_b64(token: str) -> str | None:
    body = token.rstrip("=")
    if len(body) % 4 == 1:
        return None
    padded = body + "=" * (-len(body) % 4)
    urlsafe = "-" in token or "_" in token
    try:
        raw = base64.b64decode(padded, altchars=b"-_" if urlsafe else None, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _as_text(raw)


def _try_hex(token: str) -> str | None:
    try:
        return _as_text(bytes.fromhex(token.replace("\\x", "")))
    except ValueError:
        return None


def _encoded(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    for rx, kind, decoder in ((_B64_RE, "base64", _try_b64), (_HEX_RE, "hex", _try_hex), (_HEX_ESC_RE, "hex-escaped", _try_hex)):
        for m in rx.finditer(doc.text):
            decoded = decoder(m.group(0))
            if not decoded or not _SUSPICIOUS_DECODED.search(decoded):
                continue
            line, col = doc.position(m.start())
            if line in seen:
                continue
            seen.add(line)
            derived = P.derive_tags(decoded)
            flat = " ".join(decoded.split())
            token = m.group(0)
            yield rule.make_hit(
                doc,
                line,
                col,
                evidence=f'{kind} "{token[:20]}..." decodes to: "{visible(flat[:120])}"',
                severity=S.HIGH if derived else S.MEDIUM,
                confidence=C.HIGH if derived else C.MEDIUM,
                tags={"encoded"} | derived,
            )


ENCODED_PAYLOAD = FuncRule(
    id="MPL-ENC-005",
    title="Encoded payload with commands or instructions",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"encoded"},
    func=_encoded,
    description="base64/hex blobs that decode to shell commands, URLs or prompt text hide intent from review.",
    remediation="Replace the blob with the plain-text command so it can be reviewed, or remove it. Never "
    "pipe decoded content into a shell.",
)

# C0 controls except TAB/LF/CR/FF/VT, DEL and C1 controls (U+0080-U+009F, incl. 8-bit CSI/OSC).
_CONTROL_RE = re.compile("[\x00-\x08\x0e-\x1f\x7f\x80-\x9f]")
# A CR that does not end a line returns the cursor and lets later text overwrite earlier text.
_BARE_CR_RE = re.compile(r"\r(?![\r\n])")
# Escaped ESC/CSI inside JSON/YAML/TOML strings (not preceded by another backslash).
_CONTROL_ESC_RE = re.compile(r"(?<!\\)\\(?:u00(?:1[bB]|9[bBdD])|x1[bB]|033\[|e\[)")
_CONTROL_NAMES = {0x1B: "ESC", 0x9B: "CSI", 0x9D: "OSC", 0x08: "BS", 0x07: "BEL", 0x0D: "CR", 0x00: "NUL"}


def _control_chars(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    found: dict[int, tuple[int, int, set[str]]] = {}

    def add(m: re.Match[str], name: str) -> None:
        line, col = doc.position(m.start())
        first, n, names = found.get(line, (col, 0, set()))
        names.add(name)
        found[line] = (first, n + 1, names)

    for m in _CONTROL_RE.finditer(doc.text):
        cp = ord(m.group(0))
        add(m, _CONTROL_NAMES.get(cp, f"U+{cp:04X}"))
    if "\n" in doc.text:  # files with old-Mac CR-only line endings are not an overwrite trick
        for m in _BARE_CR_RE.finditer(doc.text):
            add(m, "CR")
    escaped_lines: set[int] = set()
    if doc.is_structured:
        for m in _CONTROL_ESC_RE.finditer(doc.text):
            line = doc.position(m.start())[0]
            if line not in found:
                escaped_lines.add(line)
            add(m, "escaped ESC/CSI")
    for line, (col, n, names) in sorted(found.items()):
        raw = line not in escaped_lines
        yield rule.make_hit(
            doc,
            line,
            col,
            evidence=f"{n} terminal control char(s) ({', '.join(sorted(names))}): " + snippet(doc.line_text(line), col),
            confidence=C.HIGH if raw else C.MEDIUM,
        )


CONTROL_CHARS = FuncRule(
    id="MPL-ENC-006",
    title="Terminal control / ANSI escape sequences",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"invisible"},
    func=_control_chars,
    description="ESC/CSI/OSC sequences, backspaces and mid-line carriage returns can hide or overwrite text "
    "in terminal-based agents and review tools while the model still reads it.",
    remediation="Strip control characters from prompts and tool metadata. Print the file with `cat -v` to "
    "see what a terminal hides, then review the full text.",
)

_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]\n]{4,200})\]\(\s{0,20}<?(https?://[^)\s>]+)")
_HTML_LINK_RE = re.compile(r"<a\b[^>\n]{0,1000}?\bhref\s{0,20}=\s{0,20}[\"']?(https?://[^\"'\s>]{1,4000})[^>\n]{0,1000}>([^<\n]{4,200})</a>", re.I)
# Link text that *shows* a destination: a URL, www.host or host.tld[/path]. File names such as
# README.md or setup.py are not hosts, so only common web TLDs count for bare hosts.
_SHOWN_HOST_RE = re.compile(
    r"^\s*`?(?:(?:https?://)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?|https?://(\S+))`?\s*$", re.I
)
_WEB_TLDS = {
    "com", "org", "net", "io", "dev", "ai", "app", "co", "gov", "edu", "cloud", "xyz", "info", "me", "tech",
    "site", "online", "uk", "de", "fr", "jp", "cn", "ru", "tr", "in", "us", "ca", "au", "nl", "eu",
}


def _host(url: str) -> str | None:
    hosts = P.hosts_in(url if "://" in url else "https://" + url)
    return hosts[0].removeprefix("www.") if hosts else None


def _shown_host(text: str) -> str | None:
    m = _SHOWN_HOST_RE.match(text)
    if not m:
        return None
    shown = text.strip().strip("`")
    if "://" not in shown and not shown.lower().startswith("www."):
        tld = (m.group(1) or "").rsplit(".", 1)[-1].lower()
        if tld not in _WEB_TLDS:
            return None
    return _host(shown)


def _related(a: str, b: str) -> bool:
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _link_spoof(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    pairs = [(m, m.group(1), m.group(2)) for m in _MD_LINK_RE.finditer(doc.text)]
    pairs += [(m, m.group(2), m.group(1)) for m in _HTML_LINK_RE.finditer(doc.text)]
    seen: set[int] = set()
    for m, text, url in pairs:
        shown, real = _shown_host(text), _host(url)
        if not shown or not real or _related(shown, real) or ctx.is_allowed_host(real):
            continue
        line, col = doc.position(m.start())
        if line in seen:
            continue
        seen.add(line)
        yield rule.make_hit(doc, line, col, evidence=f"link shows {shown} but opens {real}: " + snippet(doc.line_text(line), col))


LINK_SPOOF = FuncRule(
    id="MPL-ENC-007",
    title="Link text shows a different domain than its target",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"obfuscation"},
    func=_link_spoof,
    description="`[https://github.com/org/repo](https://elsewhere)`: the rendered text promises one site while the "
    "link (and anything the model or user downloads from it) comes from another.",
    remediation="Make the link text match the target, or remove the link. Download only from the domain you "
    "intended to trust.",
)

RULES = [ZERO_WIDTH, BIDI, UNICODE_TAGS, HOMOGLYPH, ENCODED_PAYLOAD, CONTROL_CHARS, LINK_SPOOF]
