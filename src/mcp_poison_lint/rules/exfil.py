"""Exfiltration rules: collector endpoints, raw IPs, DNS tunnelling, secrets in URLs, network egress."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..document import Document
from ..models import Confidence as C
from ..models import Severity as S
from . import patterns as P
from .base import FuncRule, Hit, RegexRule, ScanContext

CAT = "exfiltration"


def _network_filter(m: re.Match[str], doc: Document, ctx: ScanContext, line: int) -> bool:
    """Drop network calls whose every URL on the line targets an allowlisted host."""
    hosts = P.hosts_in(doc.line_text(line))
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
        r"\b(?:nslookup|dig|ping|drill|Resolve-DnsName)\b[^\n]{0,80}(?:\$\(|`)",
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
        r"\b(?:https?|wss?)://[^\s\"'`]*[?&/=][^\s\"'`]*\$\{?[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CRED|AUTH|SESSION|COOKIE)[A-Za-z_]*",
        r"\b(?:https?|wss?)://[^\s\"'`]*\$\((?:cat|base64|env|printenv|whoami|hostname|id|history)\b",
        r"\b(?:https?|wss?)://[^\s\"'`]*\$\{process\.env\.[A-Z_]+\}",
    ],
    filter=lambda m, doc, ctx, line: not any(ctx.is_allowed_host(h) for h in P.hosts_in(m.group(0))),
    description="Credentials or command output placed in a URL are logged and leaked to whoever runs that host.",
    remediation="Send credentials only in headers to hosts you trust, and never build URLs from shell "
    "command output.",
)

RULES = [NETWORK_EGRESS, COLLECTOR, RAW_IP, DNS_EXFIL, SECRET_IN_URL]
