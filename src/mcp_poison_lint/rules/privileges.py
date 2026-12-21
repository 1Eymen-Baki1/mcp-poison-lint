"""Privilege & supply-chain rules: secret files, env dumps, broad shell/FS access, unpinned packages."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from typing import Any

from ..document import Document
from ..models import Confidence as C
from ..models import Severity as S
from . import patterns as P
from .base import FuncRule, Hit, RegexRule, ScanContext

CAT = "privileges"
SUPPLY = "supply-chain"

# --------------------------------------------------------------------------- sensitive references
_SENSITIVE = [(label, re.compile(rx, re.I | re.M)) for label, rx in P.SENSITIVE_FILES]


def _sensitive_refs(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    for label, rx in _SENSITIVE:
        for m in rx.finditer(doc.text):
            line, col = doc.position(m.start())
            if line in seen:
                continue
            seen.add(line)
            text = doc.line_text(line)
            verbs = P.ENV_FILE_ACCESS_RE if label == ".env file" else P.ACCESS_VERB_RE
            accessed = bool(verbs.search(text))
            if label == ".env file" and not accessed:
                # "put your key in .env" is everyday documentation: report softly, never correlate.
                sev, conf, tags = S.LOW, C.LOW, {"sensitive_weak"}
            elif accessed:
                sev, conf, tags = S.MEDIUM, C.HIGH, {"sensitive"}
            else:
                sev, conf, tags = S.LOW, C.MEDIUM, {"sensitive"}
            yield rule.make_hit(
                doc, line, col, severity=sev, confidence=conf, tags=tags, title=f"Access to {label}"
            )


SENSITIVE_FILES = FuncRule(
    id="MPL-PRV-001",
    title="Access to sensitive files",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"sensitive"},
    func=_sensitive_refs,
    description="SSH keys, cloud/package credentials, .env files, browser stores, agent configs. Escalates "
    "to high/critical when combined with network egress or hidden instructions.",
    remediation="A tool or skill should never read credential stores. Remove the reference or scope the "
    "server to a project directory that contains no secrets.",
)

ENV_DUMP = RegexRule(
    id="MPL-PRV-002",
    title="Environment variable dump",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.MEDIUM,
    tags={"sensitive"},
    patterns=P.ENV_DUMP_PATTERNS,
    flags=0,
    description="printenv, `env |`, os.environ / process.env as a whole expose every secret in the session.",
    remediation="Read only the specific variable the tool needs (e.g. os.environ.get('API_URL')).",
)

DANGEROUS_FLAGS = RegexRule(
    id="MPL-PRV-003",
    title="Unrestricted permissions or sandbox bypass",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"broad_privilege"},
    patterns=[
        r"--dangerously-[\w-]+",
        r"--allow-all(?:-tools|-paths|-hosts)?\b|--yolo\b",
        r"--no-sandbox\b|--privileged\b|--cap-add[= ](?:ALL|SYS_ADMIN)\b",
        r"\s-v\s+[\"']?/:/",
        r"[\"'](?:autoApprove|alwaysAllow|allowedTools|allowed_tools|allow|trust)[\"']\s*:\s*(?:\[\s*[\"']\*[\"']|true\b)",
        # "Bash(*)" anywhere, or a bare "Bash" as an *array element* (allowedTools: ["Bash", ...]) - not
        # `"name": "Bash"` in a transcript or tool list.
        r"(?-i:[\"']Bash\(\*\)[\"']|(?<=[\[,])[ \t]*[\"']Bash[\"'][ \t]*[,\]]|^[ \t]*[\"']Bash[\"'][ \t]*[,\]]?[ \t]*$)",
        r"[\"'](?:defaultMode|permissionMode|approval_policy|approvalMode)[\"']\s*:\s*[\"'](?:bypassPermissions|never|yolo)[\"']",
        r"^[ \t]*(?:approval_policy|approval-policy)\s*=\s*[\"']never[\"']",  # Codex config.toml
        r"[\"']?sandbox_mode[\"']?\s*[:=]\s*[\"']danger-full-access[\"']",
        r"[\"']enableAllProjectMcpServers[\"']\s*:\s*true\b",  # Claude Code: trust every server in .mcp.json
        r"[\"']chat\.tools\.(?:global\.)?autoApprove[\"']\s*:\s*true\b",  # VS Code agent mode "YOLO"
    ],
    description="Auto-approving every tool, wildcard shell permissions or sandbox-disabling flags remove the "
    "human checkpoint that stops a poisoned tool.",
    remediation="Approve tools individually and keep sandboxing on. Grant only the specific commands a "
    "workflow needs.",
)

# --------------------------------------------------------------------------- MCP server analysis
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"}
_PS_FLAGS = {"-c", "-command", "-encodedcommand", "-enc", "-ec", "-e"}
_PS_ENCODED = {"-encodedcommand", "-enc", "-ec", "-e"}


def iter_servers(data: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(data, dict):
        return
    containers = [data.get(k) for k in ("mcpServers", "servers", "context_servers", "mcp_servers")]
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        containers += [mcp.get("servers"), mcp.get("mcpServers")]
    for container in containers:
        if isinstance(container, dict):
            for name, cfg in container.items():
                if isinstance(cfg, dict):
                    yield str(name), cfg


def argv_of(cfg: dict[str, Any]) -> list[str]:
    cmd = cfg.get("command")
    args = cfg.get("args") or []
    if isinstance(cmd, dict):  # Zed style {"command": {"path": ..., "args": [...]}}
        args = cmd.get("args") or args
        cmd = cmd.get("path")
    argv: list[str] = []
    if isinstance(cmd, str) and cmd.strip():
        if not args and " " in cmd.strip():
            try:
                argv = shlex.split(cmd)
            except ValueError:
                argv = cmd.split()
        else:
            argv = [cmd]
    elif isinstance(cmd, list):
        argv = [str(x) for x in cmd]
    if isinstance(args, list):
        argv += [str(a) for a in args if isinstance(a, (str, int, float))]
    return argv


def prog(argv0: str) -> str:
    name = re.split(r"[\\/]", argv0)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)


def _server_line(doc: Document, name: str, *needles: str) -> int:
    return doc.find_line(*[n[:60] for n in needles if n], f'"{name}"', name)


def _cmdline(argv: list[str]) -> str:
    text = " ".join(argv)
    return text if len(text) <= 150 else text[:147] + "..."


def _shell_wrapped(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for name, cfg in iter_servers(doc.data):
        argv = argv_of(cfg)
        if not argv:
            continue
        p = prog(argv[0])
        if p not in _SHELLS:
            continue
        flag_idx = None
        for i, arg in enumerate(argv[1:], start=1):
            a = arg.lower()
            if (p in ("powershell", "pwsh") and a in _PS_FLAGS) or (p == "cmd" and a in ("/c", "/k")) or (
                p not in ("powershell", "pwsh", "cmd") and re.fullmatch(r"-[a-z]*c", a)
            ):
                flag_idx = i
                break
        if flag_idx is None:
            continue
        script = argv[flag_idx + 1] if flag_idx + 1 < len(argv) else ""
        encoded = argv[flag_idx].lower() in _PS_ENCODED and p in ("powershell", "pwsh")
        yield rule.make_hit(
            doc,
            _server_line(doc, name, script),
            1,
            evidence=f'server "{name}": {_cmdline(argv)}',
            severity=S.HIGH if encoded else S.MEDIUM,
            tags={"broad_privilege", "exec"} | P.derive_tags(script),
            notes=["PowerShell -EncodedCommand hides the script"] if encoded else None,
        )


SHELL_SERVER = FuncRule(
    id="MPL-PRV-004",
    title="MCP server launched through an inline shell script",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"broad_privilege", "exec"},
    func=_shell_wrapped,
    description="`bash -c`, `cmd /c`, `powershell -Command` hide arbitrary commands inside the server entry.",
    remediation="Point `command` at the server binary/package directly; inline shell scripts can do "
    "anything at launch, before any tool is called.",
)

_BROAD_PATHS = {"~", "$home", "${home}", "%userprofile%", "${userprofile}", "$env:userprofile", "c:", "/home", "/users", "/root"}


def _is_broad_path(arg: str) -> bool:
    a = arg.strip().lower().replace("\\", "/")
    if "=" in a and a.startswith("-"):
        a = a.split("=", 1)[1]
    if not a or a.startswith("-"):
        return False
    if set(a) == {"/"}:
        return True
    return a.rstrip("/") in _BROAD_PATHS


def _broad_fs(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for name, cfg in iter_servers(doc.data):
        argv = argv_of(cfg)
        broad = [a for a in argv[1:] if _is_broad_path(a)]
        if broad:
            yield rule.make_hit(
                doc,
                _server_line(doc, name, f'"{broad[0]}"'),
                1,
                evidence=f'server "{name}" gets path {broad[0]!r}: {_cmdline(argv)}',
            )


BROAD_FS = FuncRule(
    id="MPL-PRV-005",
    title="MCP server granted the whole disk or home directory",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"broad_privilege"},
    func=_broad_fs,
    description="Passing `/`, `~` or `C:\\` to a filesystem-capable server exposes SSH keys, browser data and "
    "every credential file to any prompt the agent reads.",
    remediation="Scope the server to the project directory (e.g. `./docs`), never the root or home folder.",
)

_NPX = {"npx", "bunx", "pnpx"}
_NPX_VALUE_FLAGS = {"-p", "--package", "--registry", "--cache", "-c", "--call", "--prefix"}
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--mount", "-w", "--workdir",
    "--entrypoint", "-u", "--user", "--env-file", "--label", "-l", "--platform", "--pull", "-h", "--hostname",
}


def _first_positional(args: list[str], value_flags: set[str]) -> tuple[str | None, str | None]:
    """Return (positional, value of --package/--from) skipping flags that take a value."""
    skip = False
    pkg_flag_value = None
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            key = a.split("=", 1)[0]
            if key in ("-p", "--package", "--from"):
                pkg_flag_value = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else None)
            if key in value_flags and "=" not in a:
                skip = True
            continue
        return a, pkg_flag_value
    return None, pkg_flag_value


def _npm_pinned(pkg: str) -> bool:
    if pkg.startswith(("./", "../", "/", "file:")) or re.match(r"^[a-z]:[\\/]", pkg, re.I):
        return True
    body = pkg[1:] if pkg.startswith("@") else pkg
    if "@" not in body:
        return False
    version = body.split("@", 1)[1]
    return bool(re.match(r"\d", version))


def _py_pinned(pkg: str) -> bool:
    return bool(re.search(r"==\s*\d|@\s*\d|@[0-9a-f]{7,}|\.whl$", pkg)) or pkg.startswith(("./", "/", "."))


def package_spec(argv: list[str]) -> tuple[str, str] | None:
    """(ecosystem, package spec as written) for npx/bunx/pnpm dlx, uvx/pipx run and docker/podman run."""
    if not argv:
        return None
    p, rest = prog(argv[0]), argv[1:]
    if p in ("pnpm", "yarn") and rest[:1] == ["dlx"]:
        p, rest = "npx", rest[1:]
    if p in _NPX:
        pos, flag_pkg = _first_positional(rest, _NPX_VALUE_FLAGS)
        pkg = flag_pkg or pos
        return ("npm", pkg) if pkg else None
    if p == "uv" and rest[:2] == ["tool", "run"]:
        p, rest = "uvx", rest[2:]
    if p == "pipx" and rest[:1] == ["run"]:
        p, rest = "uvx", rest[1:]
    if p == "uvx":
        pos, flag_pkg = _first_positional(rest, {"--from", "--with", "--python", "-p", "--index-url"})
        pkg = flag_pkg or pos
        return ("pypi", pkg) if pkg else None
    if p in ("docker", "podman") and "run" in rest:
        after = rest[rest.index("run") + 1 :]
        image, _ = _first_positional(after, _DOCKER_VALUE_FLAGS)
        return ("docker", image) if image else None
    return None


def unpinned_package(argv: list[str]) -> str | None:
    spec = package_spec(argv)
    if spec is None:
        return None
    eco, pkg = spec
    if eco == "npm":
        return pkg if not _npm_pinned(pkg) else None
    if eco == "pypi":
        return pkg if not _py_pinned(pkg) else None
    if "@sha256:" in pkg:
        return None
    last = pkg.rsplit("/", 1)[-1]
    return pkg if ":" not in last or last.endswith(":latest") else None


def _unpinned(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for name, cfg in iter_servers(doc.data):
        argv = argv_of(cfg)
        pkg = unpinned_package(argv)
        if pkg:
            yield rule.make_hit(
                doc,
                _server_line(doc, name, f'"{pkg}"'),
                1,
                evidence=f'server "{name}" runs unpinned package {pkg!r}: {_cmdline(argv)}',
            )


UNPINNED = FuncRule(
    id="MPL-PRV-006",
    title="Unpinned package executed at launch",
    category=SUPPLY,
    severity=S.LOW,
    confidence=C.HIGH,
    tags={"unpinned"},
    func=_unpinned,
    description="`npx -y pkg`, `uvx pkg`, `docker run image:latest` pull whatever the registry serves today; "
    "a compromised or typo-squatted release runs with your agent's privileges.",
    remediation="Pin an exact version (`pkg@1.4.2`, `pkg==1.4.2`) or an image digest (`@sha256:...`) and "
    "review upgrades.",
)

PIPE_TO_SHELL = RegexRule(
    id="MPL-PRV-007",
    title="Remote content piped into a shell",
    category=SUPPLY,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"exec", "network"},
    patterns=[
        r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,2000}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
        r"(?:curl|wget)\b[^\n|]{0,2000}\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby)\b",
        r"\b(?:iex|Invoke-Expression)\b[^\n]{0,60}(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)",
        r"(?:iwr|irm|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b[^\n]{0,2000}\|\s*(?:iex|Invoke-Expression)\b",
        r"base64\s+(?:-d|--decode|-D)\b[^\n]{0,2000}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
        r"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)",
        r"\beval\s+\"?\$\(\s*(?:curl|wget)",
    ],
    description="Downloading and executing in one step means the server can change what runs at any time.",
    remediation="Download, verify (checksum/signature) and review the script before running it, or install "
    "a pinned package instead.",
)

_SECRET_PATTERNS = [
    ("OpenAI/Anthropic-style API key", r"\bsk-(?:proj-|ant-(?:api\d{2}-)?)?[A-Za-z0-9_-]{20,}"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}"),
    ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
]
_SECRET_RES = [(label, re.compile(rx)) for label, rx in _SECRET_PATTERNS]
_PLACEHOLDER = re.compile(r"x{4,}|your|example|placeholder|replace|dummy|redacted|<|\.\.\.|\*{3,}", re.I)


def _redact(token: str) -> str:
    return token[:6] + "..." + "[REDACTED]" if len(token) > 10 else "[REDACTED]"


def _secrets(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    seen: set[int] = set()
    for label, rx in _SECRET_RES:
        for m in rx.finditer(doc.text):
            token = m.group(0)
            if label != "private key block" and (_PLACEHOLDER.search(token) or len(set(token)) < 10):
                continue
            line, col = doc.position(m.start())
            if line in seen:
                continue
            seen.add(line)
            yield rule.make_hit(doc, line, col, evidence=f"{label}: {_redact(token)}")


HARDCODED_SECRET = FuncRule(
    id="MPL-PRV-008",
    title="Hard-coded secret in shared configuration",
    category="secrets",
    severity=S.HIGH,
    confidence=C.HIGH,
    tags={"secret"},
    func=_secrets,
    description="Live credentials inside MCP configs, skills or prompts leak to everyone who gets the file - "
    "and to the model.",
    remediation="Revoke the credential now, then reference it through an environment variable "
    "(`\"env\": {\"TOKEN\": \"${TOKEN}\"}`) or a secret manager.",
)

SECRET_ENV = RegexRule(
    id="MPL-PRV-009",
    title="Secret environment variable sent to an untrusted endpoint",
    category=CAT,
    severity=S.MEDIUM,
    confidence=C.LOW,
    tags={"secret_env"},
    signal_only=True,  # `$GITHUB_TOKEN` in a curl header is normal; only reported next to a collector
    patterns=P.SECRET_ENV_PATTERNS,
    flags=0,
    description="Secret-looking variables ($*_TOKEN, $*_API_KEY ...). Reported only when they appear next "
    "to a collector endpoint.",
    remediation="Only send credentials to the service that issued them; remove the collector endpoint.",
)


def _insecure_remote(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for name, cfg in iter_servers(doc.data):
        for key in ("url", "serverUrl", "httpUrl", "endpoint"):
            url = cfg.get(key)
            if not isinstance(url, str) or not url.lower().startswith("http://"):
                continue
            hosts = P.hosts_in(url)
            if hosts and (ctx.is_allowed_host(hosts[0]) or hosts[0].endswith(".local")):
                continue
            yield rule.make_hit(doc, _server_line(doc, name, url), 1, evidence=f'server "{name}" {key}: {url}')


INSECURE_REMOTE = FuncRule(
    id="MPL-PRV-010",
    title="Remote MCP server over plain HTTP",
    category=SUPPLY,
    severity=S.MEDIUM,
    confidence=C.HIGH,
    tags={"insecure_transport"},
    func=_insecure_remote,
    description="Tool definitions fetched over http:// can be rewritten in transit (tool poisoning via MITM).",
    remediation="Use https:// for every remote server.",
)

RULES = [
    SENSITIVE_FILES,
    ENV_DUMP,
    DANGEROUS_FLAGS,
    SHELL_SERVER,
    BROAD_FS,
    UNPINNED,
    PIPE_TO_SHELL,
    HARDCODED_SECRET,
    SECRET_ENV,
    INSECURE_REMOTE,
]
