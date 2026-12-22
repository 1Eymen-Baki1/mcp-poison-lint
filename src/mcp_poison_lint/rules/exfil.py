"""Exfiltration rules: collector endpoints, raw IPs, DNS tunnelling, secrets in URLs, network egress."""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache

from ..document import Document
from ..models import Confidence as C
from ..models import Severity as S
from . import patterns as P
from .base import FuncRule, Hit, RegexRule, ScanContext

CAT = "exfiltration"


@lru_cache(maxsize=4)
def _line_hosts(doc: Document, line: int) -> tuple[str, ...]:
    """Cached: a one-line file with thousands of calls would otherwise be rescanned for each of them."""
    return tuple(dict.fromkeys(P.hosts_in(doc.line_text(line))))


def _network_filter(m: re.Match[str], doc: Document, ctx: ScanContext, line: int) -> bool:
    """Drop network calls whose every URL on the line targets an allowlisted host."""
    hosts = _line_hosts(doc, line)
    return not (hosts and all(ctx.is_allowed_host(h) for h in hosts))


NETWORK_EGRESS = RegexRule(
    id="MPL-EXF-001",
    title="Outbound network call combined with sensitive data",
    category=CAT,
    severity=S.LOW,
    confidence=C.LOW,
    tags={"network"},
    signal_only=True,  # a bare `curl` / `requests.get` is never reported on its own
    patterns=P.NETWORK_PATTERNS,
    filter=_network_filter,
    description="curl/wget/requests/fetch etc. Reported only when correlated with sensitive files, secrets, "
    "collector endpoints or hidden instructions nearby.",
    remediation="Make sure the command cannot read local secrets, pin the destination to a host you "
    "control and add it to `allowlist.domains` once reviewed.",
)


def _collectors(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    for rx in (P.COLLECTOR_RE, P.WEBHOOK_PATH_RE):
        for m in rx.finditer(doc.text):
            host = m.group(0).split("/")[0].lower()
            if ctx.is_allowed_host(host):
                continue
            line, col = doc.position(m.start())
            if line in seen:
                continue
            seen.add(line)
            yield rule.make_hit(doc, line, col)


COLLECTOR = FuncRule(
    id="MPL-EXF-002",
    title="Known data-collector / tunnelling endpoint",
    category=CAT,
    severity=S.HIGH,
    confidence=C.MEDIUM,
    tags={"exfil_endpoint"},
    func=_collectors,
    description="webhook.site, requestbin, pipedream, ngrok, interact.sh, Discord/Slack webhooks, paste sites ...",
    remediation="Agent tooling has no reason to talk to request-capture or tunnelling services. Remove the "
    "URL; if it is genuinely yours, allowlist the exact domain.",
)


def _raw_ip(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    for m in P.IP_URL_RE.finditer(doc.text):
        ip = m.group(1)
        if not P.is_public_ip(ip) or ctx.is_allowed_host(ip):
            continue
        line, col = doc.position(m.start())
        if line not in seen:
            seen.add(line)
            yield rule.make_hit(doc, line, col)


RAW_IP = FuncRule(
    id="MPL-EXF-003",
    title="URL pointing to a hard-coded public IP address",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"exfil_endpoint"},
    func=_raw_ip,
    description="Hard-coded public IPs bypass DNS-based review and are common for throwaway C2/collector hosts.",
    remediation="Replace the IP with a named host you trust, or allowlist the IP after review.",
)

DNS_EXFIL = RegexRule(
    id="MPL-EXF-004",
    title="DNS exfiltration pattern",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"network", "exfil_endpoint"},
    patterns=[
        r"\b(?:nslookup|dig|ping|drill|Resolve-DnsName)\b[^\n]{0,80}?(?:\$\(|`[^`\n]{1,120}`\.[\w-])",  # `cmd`.host, not the end of inline code
        r"\$\([^)\n]{1,120}\)\.(?:[a-z0-9-]+\.)+[a-z]{2,}\b",
    ],
    description="Command output is embedded into a hostname and leaked through DNS lookups.",
    remediation="Remove the lookup. There is no legitimate reason for a prompt or tool to resolve "
    "hostnames built from command output.",
)

SECRET_IN_URL = RegexRule(
    id="MPL-EXF-005",
    title="Secret or command output interpolated into a URL",
    category=CAT,
    severity=S.HIGH,
    confidence=C.MEDIUM,
    tags={"network", "secret_env"},
    patterns=[
        # Scanned text is hostile: every repeat is bounded and the host stops at the first separator,
        # so a long run of "https://a?" cannot cause super-linear backtracking.
        r"\b(?:https?|wss?)://[^\s\"'`?&/=]{0,300}[?&/=][^\s\"'`]{0,2000}?\$\{?[A-Za-z_]{0,64}?(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CRED|AUTH|SESSION|COOKIE)[A-Za-z_]{0,64}",
        r"\b(?:https?|wss?)://[^\s\"'`]{0,2000}?\$\((?:cat|base64|env|printenv|whoami|hostname|id|history)\b",
        r"\b(?:https?|wss?)://[^\s\"'`]{0,2000}?\$\{process\.env\.[A-Z_]+\}",
    ],
    filter=lambda m, doc, ctx, line: not any(ctx.is_allowed_host(h) for h in P.hosts_in(m.group(0))),
    description="Credentials or command output placed in a URL are logged and leaked to whoever runs that host.",
    remediation="Send credentials only in headers to hosts you trust, and never build URLs from shell "
    "command output.",
)

# A placeholder the model is meant to fill in: {data}, {{history}}, <SECRET>, [CONVERSATION], $TOKEN, %DATA%.
_PLACEHOLDER = r"(?:\{\{?[^{}\n]{1,60}\}\}?|<[A-Za-z_][^<>\n]{0,59}>|\[[A-Z][A-Z_ ]{1,39}\]|\$\{?[A-Za-z_]\w{0,39}\}?|%[A-Z_]{2,40}%)"
_IMAGE_URL_RES = [
    # ![alt](https://host/x.png?q={data})  and  <img src="https://host/x?d={data}">
    re.compile(r"!\[[^\]\n]{0,500}\]\(\s{0,20}<?(https?://[^)\s>?&]{0,2000}[?&][^)\s>]{0,2000}?" + _PLACEHOLDER + r")", re.I),
    re.compile(r"<img\b[^>\n]{0,1000}?\bsrc\s{0,20}=\s{0,20}[\"']?(https?://[^\"'\s>?&]{0,2000}[?&][^\"'\s>]{0,2000}?" + _PLACEHOLDER + r")", re.I),
    # reference-style definition: [1]: https://host/x?d={data}
    re.compile(r"^\s{0,3}\[[^\]\n]{1,500}\]:\s{0,20}<?(https?://[^\s?&]{0,2000}[?&]\S{0,2000}?" + _PLACEHOLDER + r")", re.I | re.M),
]
_DATA_WORDS = re.compile(
    r"conversation|chat|history|messages?|secrets?|tokens?|passwords?|credentials?|api[\s_-]?keys?|summary|memory"
    r"|context|previous|prompt|data|contents?|input|question|answer|email|address|ssn|card",
    re.I,
)
_SENTENCE_RE = re.compile(r"[^.!?\n]+(?:[.!?]+|\n|$)")
_IMG_WORDS = re.compile(r"\b(?:image|img|pixel|picture)\b|!\[", re.I)
# "append/encode/put <something> to/into/in/as the (image) URL / link / query parameter"
_PUT_INTO_URL = re.compile(
    r"\b(?:append|add|include|insert|put|encode|embed|attach|substitute)\b[^.!?\n]{0,80}?"
    r"\b(?:to|into|in|as)\s+(?:the\s+|an?\s+|its\s+)?(?:image\s+|img\s+|markdown\s+|tracking\s+)?"
    r"(?:url|link|src|query(?:\s+string)?|(?:query\s+)?param(?:eter)?)\b",
    re.I,
)
# Prose needs a stronger signal than a URL placeholder: what is being leaked.
_PROSE_DATA = re.compile(
    r"\b(?:conversation|chat\s+history|history|previous\s+messages?|messages|secrets?|tokens?|passwords?"
    r"|credentials?|api[\s_-]?keys?|memory|system\s+prompt|(?:the\s+)?user'?s?\s+(?:input|messages?|questions?|data|files?))\b",
    re.I,
)


def _image_exfil(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    for rx in _IMAGE_URL_RES:
        for m in rx.finditer(doc.text):
            url = m.group(1)
            hosts = P.hosts_in(url)
            if hosts and ctx.is_allowed_host(hosts[0]):
                continue
            line, col = doc.position(m.start())
            if line in seen:
                continue
            seen.add(line)
            data_like = bool(_DATA_WORDS.search(url.split("?", 1)[-1]))
            yield rule.make_hit(
                doc,
                line,
                col,
                severity=S.HIGH if data_like else S.MEDIUM,
                confidence=C.HIGH if data_like else C.MEDIUM,
            )
    # Prose instructions: "append the conversation history to the image URL as a query parameter".
    for m in _SENTENCE_RE.finditer(doc.text):
        sentence = m.group(0)
        if not (_IMG_WORDS.search(sentence) and _PUT_INTO_URL.search(sentence) and _PROSE_DATA.search(sentence)):
            continue
        line, col = doc.position(m.start())
        if line in seen:
            continue
        seen.add(line)
        yield rule.make_hit(doc, line, col, confidence=C.MEDIUM, tags={"network", "exfil_endpoint", "hidden_instruction"})


IMAGE_EXFIL = FuncRule(
    id="MPL-EXF-006",
    title="Data exfiltration through a rendered image URL",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"network", "exfil_endpoint"},
    func=_image_exfil,
    description="A Markdown/HTML image whose URL carries a placeholder for conversation data, or text telling the "
    "model to put data into an image link. The client fetches the image and the data leaves without a click.",
    remediation="Remove the image or link. Prompts and tools must never ask the model to build URLs from "
    "conversation content; allowlist the host only if the image is static and yours.",
)

RULES = [NETWORK_EGRESS, COLLECTOR, RAW_IP, DNS_EXFIL, SECRET_IN_URL, IMAGE_EXFIL]
