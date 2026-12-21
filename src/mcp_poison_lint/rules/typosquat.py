"""Supply-chain rule: MCP servers launched from a package whose name imitates a well-known server.

The list is static (the scanner never goes online). It holds widely installed MCP servers whose names
attackers have reason to imitate; a name one or two edits away from one of them, or a look-alike npm
scope, is far more often a typosquat than a coincidence.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..document import Document
from ..models import Confidence as C
from ..models import Severity as S
from .base import FuncRule, Hit, ScanContext
from .privileges import _cmdline, _server_line, argv_of, iter_servers, package_spec

CAT = "supply-chain"

KNOWN_PACKAGES: dict[str, frozenset[str]] = {
    "npm": frozenset(
        {
            "@modelcontextprotocol/server-filesystem",
            "@modelcontextprotocol/server-memory",
            "@modelcontextprotocol/server-everything",
            "@modelcontextprotocol/server-sequential-thinking",
            "@modelcontextprotocol/server-github",
            "@modelcontextprotocol/server-gitlab",
            "@modelcontextprotocol/server-puppeteer",
            "@modelcontextprotocol/server-brave-search",
            "@modelcontextprotocol/server-slack",
            "@modelcontextprotocol/server-postgres",
            "@modelcontextprotocol/server-google-maps",
            "@modelcontextprotocol/server-gdrive",
            "@modelcontextprotocol/server-redis",
            "@modelcontextprotocol/server-aws-kb-retrieval",
            "@modelcontextprotocol/server-everart",
            "@modelcontextprotocol/inspector",
            "@playwright/mcp",
            "@upstash/context7-mcp",
            "@supabase/mcp-server-supabase",
            "@notionhq/notion-mcp-server",
            "@stripe/mcp",
            "@sentry/mcp-server",
            "@cloudflare/mcp-server-cloudflare",
            "@browserbasehq/mcp",
            "@heroku/mcp-server",
            "@azure/mcp",
            "@anthropic-ai/claude-code",
            "@wonderwhy-er/desktop-commander",
            "@executeautomation/playwright-mcp-server",
            "chrome-devtools-mcp",
            "firecrawl-mcp",
            "mcp-remote",
            "tavily-mcp",
            "exa-mcp-server",
        }
    ),
    "pypi": frozenset(
        {
            "mcp",
            "fastmcp",
            "mcp-server-fetch",
            "mcp-server-git",
            "mcp-server-time",
            "mcp-server-sqlite",
            "mcp-server-sentry",
            "mcp-server-qdrant",
            "mcp-server-motherduck",
            "mcp-proxy",
            "mcp-atlassian",
            "markitdown-mcp",
        }
    ),
    "docker": frozenset(
        {
            "mcp/filesystem",
            "mcp/github",
            "mcp/fetch",
            "mcp/git",
            "mcp/time",
            "mcp/memory",
            "mcp/postgres",
            "mcp/puppeteer",
            "mcp/brave-search",
            "mcp/slack",
            "mcp/sequentialthinking",
            "ghcr.io/github/github-mcp-server",
        }
    ),
}
KNOWN_SCOPES = frozenset(n.split("/", 1)[0] for n in KNOWN_PACKAGES["npm"] if n.startswith("@"))


def osa_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transposition), capped at ``limit``."""
    if abs(len(a) - len(b)) >= limit:
        return limit
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) >= limit:
            return limit
        prev2, prev = prev, cur
    return min(prev[-1], limit)


def normalize(eco: str, spec: str) -> str:
    """Package name without version, tag, digest or extras."""
    spec = spec.strip()
    if eco == "npm":
        scope = ""
        if spec.startswith("@") and "/" in spec:
            scope, spec = spec.split("/", 1)
            scope += "/"
        return (scope + spec.split("@", 1)[0]).lower()
    if eco == "pypi":
        name = re.split(r"[\[<>=!~@;\s]", spec, maxsplit=1)[0]
        return re.sub(r"[-_.]+", "-", name).lower()
    name = spec.split("@", 1)[0]
    head, _, last = name.rpartition("/")
    last = last.split(":", 1)[0]
    name = f"{head}/{last}" if head else last
    return name.lower().removeprefix("docker.io/").removeprefix("library/")


def resembles(eco: str, name: str) -> tuple[str, str] | None:
    """(known name, reason) when ``name`` imitates a known package; None for exact or unrelated names."""
    known = KNOWN_PACKAGES.get(eco, frozenset())
    if not name or name in known:
        return None
    if not name.isascii():
        lookalike = next((k for k in known if osa_distance(_ascii_fold(name), k) == 0), None)
        return (lookalike or "", "non-ASCII characters in the package name")
    best: tuple[int, str] | None = None
    for k in known:
        limit = 1 if len(k) < 10 else 2
        d = osa_distance(name, k, limit + 1)
        if 0 < d <= limit and (best is None or d < best[0]):
            best = (d, k)
    if best:
        return best[1], f"{best[0]} character edit(s) away"
    if eco == "npm" and name.startswith("@") and "/" in name:
        scope = name.split("/", 1)[0]
        if scope not in KNOWN_SCOPES:
            for k in KNOWN_SCOPES:
                if len(k) >= 7 and 0 < osa_distance(scope, k) <= 2:
                    return k, "look-alike npm scope"
    return None


_FOLD = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ӏ": "l", "ο": "o", "ν": "v"})


def _ascii_fold(name: str) -> str:
    return name.translate(_FOLD)


def _typosquats(rule: FuncRule, doc: Document, ctx: ScanContext) -> Iterator[Hit]:
    for name, cfg in iter_servers(doc.data):
        argv = argv_of(cfg)
        spec = package_spec(argv)
        if spec is None:
            continue
        eco, pkg = spec
        found = resembles(eco, normalize(eco, pkg))
        if found is None:
            continue
        known, reason = found
        target = f"resembles {known!r} ({reason})" if known else reason
        yield rule.make_hit(
            doc,
            _server_line(doc, name, f'"{pkg}"'),
            1,
            evidence=f'server "{name}" runs {pkg!r}, which {target}: {_cmdline(argv)}',
        )


TYPOSQUAT = FuncRule(
    id="MPL-PRV-013",
    title="Package name imitates a well-known MCP server",
    category=CAT,
    severity=S.HIGH,
    confidence=C.MEDIUM,
    tags={"supply_chain"},
    func=_typosquats,
    description="`npx`/`uvx`/`docker run` package one or two edits away from a popular server "
    "(`server-filesytem`), a look-alike npm scope (`@modelcontextprotocal`) or non-ASCII letters in the name.",
    remediation="Compare the name character by character with the project's official install instructions and "
    "replace it with the real package; treat the machine as exposed if the look-alike already ran.",
)

RULES = [TYPOSQUAT]
