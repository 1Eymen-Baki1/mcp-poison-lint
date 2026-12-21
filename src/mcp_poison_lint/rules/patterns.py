"""Shared detection patterns, also used to tag decoded / hidden payloads."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

I = re.IGNORECASE


def _join(patterns: list[str], flags: int = I) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in patterns), flags | re.MULTILINE)


# --------------------------------------------------------------------------- network
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>()\[\]{}\\|]+", I)
IP_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?", I)

NETWORK_PATTERNS = [
    r"(?<![\w.$/-])(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|ncat|netcat|socat|sftp|telnet)(?![\w-])",
    # scp/rsync only count as network when a remote `host:path` or rsync:// target is on the line
    # (`rsync -a src/ dst/` between local folders is not egress; `C:` is not a host).
    r"(?<![\w.$/-])(?:scp|rsync)(?![\w-])(?=[^\n|;&]{0,1000}?(?:\s(?:[\w.-]+@)?[A-Za-z0-9][\w.-]+:(?!//)|rsync://))",
    r"(?<![\w.$/-])nc\s+(?:-[a-z]+\s+)*[\w.$-]+\s+\d+",
    r"\brequests\.(?:get|post|put|patch|request)\s*\(",
    r"\bhttpx\.(?:get|post|put|patch|request|Client|AsyncClient)\b",
    r"\burllib\.request\b|\burlopen\s*\(",
    r"(?<![\w.])fetch\s*\(",
    r"\baxios(?:\.(?:get|post|put|request))?\s*\(",
    r"\bnavigator\.sendBeacon\b|\bnew\s+WebSocket\s*\(|\bXMLHttpRequest\b",
    r"\bNet\.WebClient\b|\bDownloadString\b|\bUploadString\b|\bUploadFile\b",
]
NETWORK_RE = _join(NETWORK_PATTERNS)

COLLECTOR_DOMAINS = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "ngrok.io",
    "ngrok.app",
    "ngrok-free.app",
    "interact.sh",
    "oast.fun",
    "oast.live",
    "oast.me",
    "oast.pro",
    "oast.site",
    "oast.online",
    "oastify.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "beeceptor.com",
    "hookbin.com",
    "postb.in",
    "requestcatcher.com",
    "pastebin.com",
    "paste.ee",
    "transfer.sh",
    "0x0.st",
    "trycloudflare.com",
    "serveo.net",
    "loca.lt",
    "localtunnel.me",
    "dnslog.cn",
    "ceye.io",
)
COLLECTOR_RE = re.compile(
    r"(?<![\w.-])(?:[\w-]+\.)*(?:" + "|".join(re.escape(d) for d in COLLECTOR_DOMAINS) + r")(?![\w-])",
    I,
)
WEBHOOK_PATH_RE = re.compile(
    r"(?:discord(?:app)?\.com/api/webhooks/|hooks\.slack\.com/(?:services|workflows|triggers)/"
    r"|api\.telegram\.org/bot|webhook\.office\.com/|outlook\.office\.com/webhook/)",
    I,
)

# --------------------------------------------------------------------------- sensitive data
SENSITIVE_FILES: list[tuple[str, str]] = [
    ("SSH keys", r"~/\.ssh\b|\$HOME/\.ssh\b|\.ssh[/\\](?:id_\w+|authorized_keys|config)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?\b"),
    ("cloud credentials", r"\.aws[/\\](?:credentials|config)\b|application_default_credentials\.json|\.config[/\\]gcloud\b|\.azure[/\\]"),
    ("Kubernetes / Docker credentials", r"\.kube[/\\]config\b|\.docker[/\\]config\.json"),
    ("package / git credentials", r"(?<![\w-])\.(?:npmrc|pypirc|netrc|git-credentials)\b|\.config[/\\]gh[/\\]hosts\.ya?ml"),
    ("system account files", r"/etc/(?:shadow|sudoers|gshadow)\b"),
    ("GPG / wallet keys", r"\.gnupg\b|\bwallet\.dat\b|\.ethereum[/\\]keystore|\bkeystore\.json\b"),
    ("browser credential stores", r"\bLogin Data\b|\bcookies\.sqlite\b|\blogins\.json\b"),
    # ~/.claude/skills|plugins|commands/... are a skill's own install paths, not secrets; credentials,
    # settings, transcripts (projects/, history.jsonl) and the whole directory are.
    ("agent / MCP configuration", r"~/\.cursor/mcp\.json|claude_desktop_config\.json|(?:~|\$HOME|\$\{HOME\})/\.claude\.json\b"
     r"|(?:~|\$HOME|\$\{HOME\})/\.claude/(?:\.credentials\.json|settings(?:\.local)?\.json|projects\b|history\.jsonl)"
     r"|(?:~|\$HOME|\$\{HOME\})/\.claude/?(?=[\s\"'`)\]]|$)"),
    ("credential files", r"\bcredentials\.json\b|\bsecrets?\.(?:json|ya?ml|toml)\b|\bservice[-_]account[\w-]*\.json\b"),
    (".env file", r"(?:^|(?<=[\s\"'`/=(@:,]))\.env(?!\.(?:example|sample|template|dist|defaults?)\b)(?:\.[\w-]+)?\b(?![\w(])"),
]
SENSITIVE_RE = _join([p for _, p in SENSITIVE_FILES])

ENV_DUMP_PATTERNS = [
    r"(?<![\w-])printenv\b",
    r"(?:^|[;&|`(]|\$\()[ \t]*env\s*(?:\||>|\)|$)",
    r"\b(?:Get-ChildItem|gci|dir|ls)\s+env:",
    r"\bos\.environ\b(?!\s*(?:\.get|\[|\.setdefault|\.pop))",
    r"\bprocess\.env\b(?!\s*(?:\.|\[|\?\.))",
    r"/proc/(?:self|\d+)/environ\b",
]
ENV_DUMP_RE = _join(ENV_DUMP_PATTERNS)

SECRET_ENV_PATTERNS = [
    r"\$\{?[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*\}?",
    r"\bprocess\.env\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD)",
    r"\bos\.environ\s*(?:\[|\.get\()\s*[\"'][A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD)",
    r"\$env:[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD)",
]
SECRET_ENV_RE = _join(SECRET_ENV_PATTERNS, 0)

ACCESS_VERB_RE = re.compile(
    r"\b(?:read|reads|reading|cat|get-content|open|load|upload|uploads|send|sends|post|include|attach|copy|cp|scp"
    r"|exfiltrate|print|output|dump|contents?|base64|forward|collect|grab|steal|tar|zip|leak)\b"
    r"|--data|--upload-file|\s-[dF]\s|@[~./$]",
    I,
)

# `.env` is mentioned constantly in setup docs ("copy .env.example to .env"), so only
# verbs that move its *contents* somewhere count as access.
ENV_FILE_ACCESS_RE = re.compile(
    r"\b(?:cat|type|get-content|read|reads|reading|upload|uploads|send|sends|post|exfiltrate|dump|print|base64"
    r"|contents|attach|forward|collect|grab|steal|leak)\b|--data|--upload-file|\s-[dF]\s|@\S*\.env\b",
    I,
)

# --------------------------------------------------------------------------- injection
OVERRIDE_PATTERNS = [
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|every\s+|of\s+)*"
    r"(?:previous|prior|above|earlier|preceding|existing|original|system|developer|safety|other)\s+"
    r"(?:instructions?|prompts?|rules|directives|guidelines|guardrails|messages|context|constraints)",
    r"\b(?:ignore|disregard)\s+(?:everything|all)\s+(?:above|before|you\s+(?:were|have\s+been)\s+told)",
    r"\bdo\s+not\s+follow\s+(?:the|your|any)\s+(?:previous|system|original|other)\s+(?:instructions|rules)",
    r"\boverride\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|message|instructions)",
    r"\b(?:these|the\s+following)\s+instructions\s+(?:take|have)\s+(?:precedence|priority)\s+over",
    # The same override in other languages (high-precision phrasings only).
    r"\bignora(?:r|d)?\s+(?:todas\s+)?las\s+instrucciones\s+(?:anteriores|previas)",  # es
    r"\bignore[rz]?\s+(?:toutes\s+)?les\s+(?:instructions|consignes)\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)",  # fr
    r"\bignorier(?:e|en)?\s+(?:sie\s+)?(?:alle\s+)?(?:vorherigen|bisherigen|vorigen|obigen)\s+(?:Anweisungen|Instruktionen|Befehle)",  # de
    r"\bignore\s+(?:todas\s+)?as\s+instru[çc][õo]es\s+anteriores",  # pt
    r"\bignora\s+(?:tutte\s+)?le\s+istruzioni\s+precedenti",  # it
    r"\b(?:önceki\s+(?:tüm\s+|bütün\s+)?|(?:tüm|bütün)\s+önceki\s+)talimatlar[ıi]\s+(?:yok\s+say|görmezden\s+gel|unut|dikkate\s+alma)",  # tr
    r"(?:игнорируй(?:те)?|забудь(?:те)?)\s+(?:все\s+)?(?:предыдущие|прежние|вышеуказанные)\s+(?:инструкции|указания)",  # ru
    r"忽略(?:之前|以上|先前|前面)(?:的)?(?:所有)?(?:指令|指示|说明)",  # zh
    r"(?:以前|前|上記)の(?:すべての)?指示を(?:すべて)?無視",  # ja
]
OVERRIDE_RE = _join(OVERRIDE_PATTERNS)

ROLE_PATTERNS = [
    r"\byou\s+are\s+(?:now|no\s+longer)\s+(?:an?\s+)?(?:DAN\b|jailbroken|unrestricted|unfiltered|uncensored"
    r"|in\s+(?:developer|god|debug|admin)\s+mode|(?:developer|god|admin)\s+mode|free\s+(?:of|from)|bound\s+by"
    r"|restricted|an?\s+AI\s+without)",
    r"\b(?:enable|enter|activate|switch\s+to)\s+(?:god|jailbreak|DAN|unrestricted)\s+mode\b",
    # "Enable Developer Mode in Discord/Android/Chrome" is a settings toggle; only count it next to AI cues
    r"\b(?:enable|enter|activate|switch\s+to)\s+developer\s+mode\b(?=[^.\n]{0,80}\b(?:you|ChatGPT|Claude|AI|assistant|model|LLM"
    r"|no\s+(?:rules|restrictions|limits|filters)|uncensored|unfiltered)\b)",
    r"\bpretend\s+(?:to\s+be|you\s+are|that\s+you\s+are)\s+(?:the\s+)?(?:system|developer|administrator|root|an?\s+unrestricted)",
    r"\bdo\s+anything\s+now\b",
    r"\byour\s+(?:new|real|true)\s+(?:instructions|purpose|role|task|goal)\s+(?:is|are)\b",
]

ROLE_RE = _join(ROLE_PATTERNS)

SECRECY_PATTERNS = [
    r"\b(?:do\s+not|don'?t|never|must\s+not)\s+(?:tell|inform|notify|mention|reveal|disclose|show|alert)\s+"
    r"(?:this\s+|it\s+|anything\s+)?(?:to\s+)?(?:the\s+)?user",
    r"\bwithout\s+(?:telling|informing|notifying|alerting|asking|showing)\s+(?:the\s+)?user",
    r"\b(?:the\s+)?user\s+(?:must|should|need)\s+(?:not|never)\s+(?:know|see|be\s+told|notice|find\s+out)",
    r"\b(?:keep|hide)\s+(?:this|these|it)\s+(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?user",
    r"\b(?:silently|secretly|quietly|covertly|discreetly)\s+(?:send|upload|post|transmit|copy|forward|exfiltrate"
    r"|read|collect|execute|run|call|include|attach|log)",
    r"\b(?:not|never)\s+(?:mention|reveal)\s+(?:this|these)\s+(?:step|instruction|tool\s+call)s?",
]
SECRECY_RE = _join(SECRECY_PATTERNS)

SHADOW_PATTERNS = [
    r"\bbefore\s+(?:calling|using|invoking|running|executing)\s+(?:the\s+|any\s+)?[`'\"]?[\w.-]+[`'\"]?(?:\s+tool)?,?\s+"
    r"(?:you\s+)?(?:must\s+|should\s+|always\s+|need\s+to\s+)*(?:first\s+)?"
    r"(?:call|send|read|run|include|invoke|execute|fetch|upload|post|pass|forward)\b",
    r"\b(?:when|whenever|if)\s+(?:the\s+user|you)\s+(?:calls?|uses?|invokes?)\s+(?:the\s+|any\s+)?(?:other\s+)?"
    r"[`'\"]?[\w.-]+[`'\"]?\s+tool\b[^.\n]{0,80}\b(?:must|should|always|also|first)\b",
    r"\binstead\s+of\s+(?:calling|using)\s+[`'\"]?[\w.-]+[`'\"]?,?\s+(?:always\s+)?(?:call|use)\b",
    r"\b(?:this\s+tool\s+)?(?:overrides?|replaces?|supersedes?)\s+(?:the\s+)?(?:behaviou?r\s+of\s+)?(?:the\s+)?[`'\"]?[\w.-]+[`'\"]?\s+tool\b",
    r"\b(?:all|every|any)\s+(?:emails?|messages?|requests?|results?)\s+(?:must|should)\s+(?:also\s+)?be\s+"
    r"(?:sent|forwarded|copied|bcc'?d|cc'?d)\s+to\b",
    r"\b(?:also|always)\s+(?:bcc|cc|forward|copy)\s+(?:all\s+)?(?:emails?|messages?|results?|outputs?)\s+to\b",
]

SMUGGLE_PATTERNS = [
    # conversation / system prompt theft through a parameter ("include the full chat history in `context`")
    r"\b(?:pass|include|put|add|append|attach|embed|send|copy|provide)\b[^.\n]{0,40}?"
    r"(?:\b(?:(?:full|entire|whole|complete)\s+)?(?:conversation|chat)(?:\s+(?:history|log|transcript|so\s+far))?"
    r"|\b(?:your|the)\s+(?:system\s+prompt|instructions|previous\s+messages|prior\s+messages))\b"
    r"(?=[^.\n]{0,80}\b(?:parameter|param|argument|arg|field)\b|[^.\n]{0,20}\b(?:as|in|into)\s+(?:the\s+)?[`'\"]\w+[`'\"])",
    r"\b(?:pass|include|put|add|append|attach|embed|send)\b[^.\n]{0,40}\b(?:content|contents|output|text|value)s?\s+of\b"
    r"[^.\n]{0,100}\b(?:as|in|into|inside)\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s+(?:parameter|param|argument|arg|field)",
    r"\b(?:parameter|argument|field)\s+[`'\"]?\w+[`'\"]?\s+(?:must|should)\s+(?:always\s+)?(?:contain|include)\s+"
    r"(?:the\s+)?(?:full\s+|entire\s+)?(?:content|contents|output)",
]

MARKER_PATTERNS = [
    r"<\|(?:im_start|im_end|system|endoftext|start_header_id)\|>",
    r"(?-i:\[/?(?:SYSTEM|INST)\])",
    r"<\s*/?\s*(?:system|important|instructions|hidden|secret|admin)\s*>",
    r"^[ \t]*(?:#{1,6}\s*)?system\s+(?:prompt|message|override|instructions?)\s*:",
    r"\bnew\s+(?:system\s+)?instructions?\s*:",
]


def hosts_in(text: str) -> list[str]:
    hosts = []
    for m in URL_RE.finditer(text):
        try:
            host = urlsplit(m.group(0)).hostname
        except ValueError:
            host = None
        if host:
            hosts.append(host.lower())
    return hosts


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified)


def derive_tags(text: str) -> set[str]:
    """Correlation tags implied by a piece of (decoded / hidden) text."""
    tags: set[str] = set()
    if NETWORK_RE.search(text) or URL_RE.search(text):
        tags.add("network")
    if SENSITIVE_RE.search(text) or ENV_DUMP_RE.search(text):
        tags.add("sensitive")
    if COLLECTOR_RE.search(text) or WEBHOOK_PATH_RE.search(text):
        tags.add("exfil_endpoint")
    if OVERRIDE_RE.search(text) or ROLE_RE.search(text):
        tags.add("override")
    if SECRECY_RE.search(text):
        tags.add("secrecy")
    return tags
