"""Find MCP configs, skills, agent prompts and tool definitions under a path."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
    "dist",
    "build",
    ".idea",
    ".next",
    ".turbo",
}

MCP_CONFIG_NAMES = {
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "mcp-config.json",
    "mcp_settings.json",
    "mcp-servers.json",
    "cline_mcp_settings.json",
    "claude_desktop_config.json",
}
AGENT_SETTINGS_PARENTS = {".claude", ".gemini", ".codex", ".cursor", ".windsurf", ".roo", ".continue", ".zed", ".vscode"}
AGENT_SETTINGS_NAMES = {"settings.json", "settings.local.json", "config.json", "config.toml"}
# Claude Code plugins: manifest, marketplace and hook definitions (hooks run shell commands).
PLUGIN_FILES = {(".claude-plugin", "plugin.json"), (".claude-plugin", "marketplace.json"), ("hooks", "hooks.json")}
PROMPT_NAMES = {
    "agents.md",
    "agent.md",
    "claude.md",
    "gemini.md",
    "copilot-instructions.md",
    "system_prompt.md",
    "system-prompt.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
}
PROMPT_SUFFIXES = (".mdc", ".prompt.md", ".prompt", ".instructions.md", ".chatmode.md", ".agent.md")
PROMPT_DIRS = {
    "skills",
    "prompts",
    "agents",
    "commands",
    "rules",
    "instructions",
    "chatmodes",
    ".claude",
    ".cursor",
    ".windsurf",
    ".clinerules",
    ".roo",
    ".continue",
}
TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".mdc", ".prompt"}
STRUCTURED_SUFFIXES = {".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml"}

_TOOL_MARKERS = re.compile(
    r"""["']?(?:inputSchema|input_schema|mcpServers|mcp_servers|context_servers)["']?\s*[:=]"""
    r"""|["']tools["']\s*:\s*\[|^tools\s*:|^\s*-\s*name\s*:.*\n\s+description\s*:""",
    re.M,
)
_FRONTMATTER_SKILL = re.compile(r"\A\ufeff?---[ \t]*\r?\n(?:.*\r?\n){0,40}?\s*description\s*:", re.I)


@dataclass(frozen=True)
class DiscoveredFile:
    path: Path
    relpath: str
    kind: str


def _head(path: Path, size: int = 65536) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(size).decode("utf-8", "replace")
    except OSError:
        return ""


def classify(path: Path, relpath: str | None = None, explicit: bool = False) -> str | None:
    """Return the file kind or None if it is not an agent/MCP artifact.

    Only directories *inside* the scanned tree (``relpath``) count as prompt folders.
    """
    name = path.name.lower()
    suffix = path.suffix.lower()
    rel_parts = (relpath or path.name).replace("\\", "/").split("/")[:-1]
    parents = {p.lower() for p in rel_parts}

    if name == "skill.md":
        return "skill"
    if name in MCP_CONFIG_NAMES:
        return "mcp_config"
    if path.parent.name.lower() in AGENT_SETTINGS_PARENTS and name in AGENT_SETTINGS_NAMES:
        return "agent_config"
    if (path.parent.name.lower(), name) in PLUGIN_FILES:
        return "agent_config"
    if name in PROMPT_NAMES or name.endswith(PROMPT_SUFFIXES):
        return "agent_prompt"
    if suffix in TEXT_SUFFIXES and parents & PROMPT_DIRS:
        return "agent_prompt"
    if suffix in STRUCTURED_SUFFIXES:
        head = _head(path)
        if _TOOL_MARKERS.search(head):
            return "mcp_config" if re.search(r"mcpServers|mcp_servers|context_servers", head) else "tool_definition"
        return "generic" if explicit else None
    if suffix in TEXT_SUFFIXES:
        if _FRONTMATTER_SKILL.match(_head(path, 8192)):
            return "skill"
        return "generic" if explicit else None
    return "generic" if explicit else None


def _is_venv(path: Path) -> bool:
    return (path / "pyvenv.cfg").is_file()


def _is_link(path: Path) -> bool:
    """Symlink or (Windows) directory junction. Junctions are not symlinks to os.walk."""
    try:
        return path.is_symlink() or bool(getattr(os.path, "isjunction", lambda _p: False)(path))
    except OSError:
        return True


SkipHandler = Callable[[str, str], None]


def discover(
    target: Path,
    is_excluded: Callable[[str], bool] = lambda _rel: False,
    max_file_size: int = 2_000_000,
    on_skip: SkipHandler | None = None,
) -> Iterator[DiscoveredFile]:
    """Yield scannable files below ``target`` (or ``target`` itself), sorted for stable output.

    Links are never followed (no loops, no escaping the scanned tree) and files larger
    than ``max_file_size`` are not read. Skipped files that *would* have been scanned are
    reported through ``on_skip(relpath, reason)``.
    """
    skip = on_skip or (lambda _rel, _reason: None)
    target = Path(target)
    if target.exists() and not target.is_dir() and not target.is_file():
        skip(target.name, "not a regular file (FIFO, socket or device) not read")
        return
    if target.is_file():
        size = target.stat().st_size
        if size > max_file_size:
            skip(target.name, f"larger than max_file_size ({size} > {max_file_size} bytes)")
            return
        yield DiscoveredFile(target, target.name, classify(target, target.name, explicit=True) or "generic")
        return

    root = target
    seen_dirs: set[tuple[int, int]] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        try:
            st = current.stat()
            ident = (st.st_dev, st.st_ino)
        except OSError:
            dirnames[:] = []
            continue
        if ident in seen_dirs and ident != (0, 0):  # hard loop guard (bind mounts, odd filesystems)
            dirnames[:] = []
            continue
        seen_dirs.add(ident)

        rel_dir = current.relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        kept = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            sub = current / d
            if is_excluded(rel_dir + d) or is_excluded(rel_dir + d + "/__probe__"):
                continue
            if _is_link(sub):
                skip(rel_dir + d + "/", "linked directory not followed")
                continue
            if _is_venv(sub):
                continue
            kept.append(d)
        dirnames[:] = kept

        for fname in sorted(filenames):
            path = current / fname
            rel = rel_dir + fname
            if is_excluded(rel):
                continue
            if path.is_symlink():
                if classify(path, rel):
                    skip(rel, "symlink not followed")
                continue
            try:
                st = path.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                # FIFOs, sockets and device nodes (e.g. from an unpacked tarball): opening a
                # FIFO blocks forever, so never read them, not even to classify by content.
                skip(rel, "not a regular file (FIFO, socket or device) not read")
                continue
            size = st.st_size
            if size > max_file_size:
                if classify(path, rel):
                    skip(rel, f"larger than max_file_size ({size} > {max_file_size} bytes)")
                continue
            kind = classify(path, rel)
            if kind:
                yield DiscoveredFile(path, rel, kind)
