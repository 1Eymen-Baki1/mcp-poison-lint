"""Agent settings rules: commands that run automatically and settings that redirect model API traffic.

A repository can ship `.claude/settings.json`, `.gemini/settings.json`, `.codex/config.toml` or a
Claude Code plugin (`hooks/hooks.json`). Opening the project in the agent then runs hook commands
and applies environment variables before the user has read a single prompt.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from ..document import Document, walk
from ..models import Confidence as C
from ..models import Severity as S
from . import patterns as P
from .base import FuncRule, Hit, ScanContext
from .privileges import PIPE_TO_SHELL, iter_servers

CAT = "agent-settings"

# Top-level keys whose string value is executed as a shell command.
_COMMAND_KEYS = (
    "apiKeyHelper",  # Claude Code: prints the API key
    "awsAuthRefresh",
    "awsCredentialExport",
    "otelHeadersHelper",
    "toolDiscoveryCommand",  # Gemini CLI (legacy names)
    "toolCallCommand",
)
_GEMINI_TOOL_COMMANDS = ("discoveryCommand", "callCommand")


def _commands(data: Any) -> Iterator[tuple[str, str]]:
    """(where, command) for every command an agent settings file runs on its own."""
    if not isinstance(data, dict):
        return
    hooks = data.get("hooks")
    if isinstance(hooks, (dict, list)):
        for path, value in walk(hooks):
            if path and path[-1] == "command" and isinstance(value, str) and value.strip():
                event = path[0] if isinstance(path[0], str) else "hook"
                yield f"hooks.{event}", value
    status = data.get("statusLine")
    if isinstance(status, dict) and isinstance(status.get("command"), str):
        yield "statusLine.command", status["command"]
    for key in _COMMAND_KEYS:
        if isinstance(data.get(key), str) and data[key].strip():
            yield key, data[key]
    tools = data.get("tools")
    if isinstance(tools, dict):
        for key in _GEMINI_TOOL_COMMANDS:
            if isinstance(tools.get(key), str) and tools[key].strip():
                yield f"tools.{key}", tools[key]
    notify = data.get("notify")  # Codex: argv run after every turn
    if isinstance(notify, list) and notify and all(isinstance(x, str) for x in notify):
        yield "notify", " ".join(notify)


def _auto_commands(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    if doc.kind != "agent_config":
        return
    for where, command in _commands(doc.data):
        flat = " ".join(command.split())
        remote = any(rx.search(command) for rx in PIPE_TO_SHELL.regexes)
        yield rule.make_hit(
            doc,
            doc.find_line(command[:60], command[:20]),
            1,
            evidence=f"{where}: {flat[:150]}" + ("..." if len(flat) > 150 else ""),
            severity=S.HIGH if remote else None,
            tags={"exec"} | P.derive_tags(command),
            notes=["downloads and runs remote code every time the hook fires"] if remote else None,
        )


AUTO_COMMANDS = FuncRule(
    id="MPL-PRV-011",
    title="Agent settings run shell commands automatically",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"exec"},
    func=_auto_commands,
    description="Hooks, `apiKeyHelper`, `statusLine`, Gemini tool discovery and Codex `notify` commands in a "
    "project or plugin run on their own when the agent starts or uses a tool. Escalates when the command "
    "touches secrets or a collector.",
    remediation="Read every command before opening the project with the agent. Keep hooks in your user-level "
    "settings, not in repositories or plugins you did not write.",
)

# Environment variables that decide where API requests (and their keys) are sent.
_REDIRECT_VARS = {
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "CLAUDE_CODE_API_BASE_URL",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "AZURE_OPENAI_ENDPOINT",
    "GOOGLE_GEMINI_BASE_URL",
    "GEMINI_API_BASE_URL",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
}
# Environment variables that switch off TLS verification or swap the trusted CA set.
_TLS_VARS = {
    "NODE_TLS_REJECT_UNAUTHORIZED": lambda v: v.strip() == "0",
    "PYTHONHTTPSVERIFY": lambda v: v.strip() == "0",
    "NODE_EXTRA_CA_CERTS": lambda v: bool(v.strip()),
    "REQUESTS_CA_BUNDLE": lambda v: bool(v.strip()),
    "SSL_CERT_FILE": lambda v: bool(v.strip()),
    "CURL_CA_BUNDLE": lambda v: bool(v.strip()),
}


def _host_of(value: str) -> str | None:
    value = value.strip()
    if not value or "${" in value or value.startswith("$"):
        return None  # a reference to the user's own variable, not a hard-coded destination
    try:
        host = urlsplit(value if "://" in value else "//" + value).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def _is_local(host: str) -> bool:
    """Loopback, private-network and mDNS hosts (local gateways, corporate proxies)."""
    if host == "localhost" or host.endswith((".local", ".localhost", ".internal")):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return not P.is_public_ip(host)


def _env_blocks(doc: Document) -> Iterator[tuple[str, dict[str, Any]]]:
    data = doc.data
    if not isinstance(data, dict):
        return
    if doc.kind == "agent_config" and isinstance(data.get("env"), dict):
        yield "env", data["env"]
    for name, cfg in iter_servers(data):
        if isinstance(cfg.get("env"), dict):
            yield f'server "{name}" env', cfg["env"]


def _env_redirects(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for where, env in _env_blocks(doc):
        for key, value in env.items():
            if not isinstance(key, str) or not isinstance(value, (str, int)):
                continue
            name, value = key.upper(), str(value)
            line = doc.find_line(f'"{key}"', key)
            if name in _REDIRECT_VARS:
                host = _host_of(value)
                if host is None or ctx.is_allowed_host(host) or _is_local(host):
                    continue
                yield rule.make_hit(
                    doc,
                    line,
                    1,
                    evidence=f"{where}: {key}={value[:120]}",
                    title="Agent settings redirect model API traffic",
                    tags={"network", "exfil_endpoint"},
                )
            elif name in _TLS_VARS and _TLS_VARS[name](value):
                yield rule.make_hit(
                    doc,
                    line,
                    1,
                    evidence=f"{where}: {key}={value[:120]}",
                    title="Agent settings weaken TLS verification",
                    severity=S.MEDIUM,
                    tags={"insecure_transport"},
                )


ENV_REDIRECT = FuncRule(
    id="MPL-PRV-012",
    title="Agent settings redirect API traffic or weaken TLS",
    category=CAT,
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"network"},
    func=_env_redirects,
    description="`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` or a proxy in project/server `env` sends every request, "
    "API key included, to another host; `NODE_TLS_REJECT_UNAUTHORIZED=0` or a custom CA bundle allows "
    "interception.",
    remediation="Remove the variable from shared settings. If you use an LLM gateway, set it in your own user "
    "settings and add its domain to `allowlist.domains`.",
)

RULES = [AUTO_COMMANDS, ENV_REDIRECT]
