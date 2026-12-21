"""A scanned file: raw text, line mapping and lazily parsed structure."""

from __future__ import annotations

import bisect
import json
import re
import tomllib
from collections.abc import Iterator
from functools import cached_property
from pathlib import Path
from typing import Any

try:  # optional, only used for YAML tool definitions
    import yaml as _yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - depends on environment
    _yaml = None

def yaml_available() -> bool:
    """True when the optional PyYAML dependency is importable (`pip install mcp-poison-lint[yaml]`)."""
    return _yaml is not None


MARKDOWN_SUFFIXES = {".md", ".mdc", ".markdown", ".prompt", ".txt"}
MARKDOWN_NAMES = {".cursorrules", ".windsurfrules", ".clinerules"}
JSON_SUFFIXES = {".json", ".jsonc", ".json5"}
YAML_SUFFIXES = {".yaml", ".yml"}
STRUCTURED_SUFFIXES = JSON_SUFFIXES | YAML_SUFFIXES | {".toml"}

_FRONTMATTER_RE = re.compile(r"---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", re.S)
_FM_KEY_RE = re.compile(
    r"^(description|instructions|prompt|system_prompt|when_to_use)\s*:\s*(.*)$", re.I
)


class Document:
    def __init__(self, path: Path, relpath: str, text: str, kind: str) -> None:
        self.path = path
        self.relpath = relpath
        self.text = text
        self.kind = kind
        self._starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def __repr__(self) -> str:
        return f"Document({self.relpath!r}, kind={self.kind!r})"

    @cached_property
    def lines(self) -> list[str]:
        return self.text.split("\n")

    @property
    def suffix(self) -> str:
        return self.path.suffix.lower()

    @property
    def is_markdown(self) -> bool:
        return self.suffix in MARKDOWN_SUFFIXES or self.path.name.lower() in MARKDOWN_NAMES

    @property
    def is_structured(self) -> bool:
        return self.suffix in STRUCTURED_SUFFIXES

    def position(self, offset: int) -> tuple[int, int]:
        """Map a character offset to a 1-based (line, column)."""
        idx = bisect.bisect_right(self._starts, offset) - 1
        return idx + 1, offset - self._starts[idx] + 1

    def line_start(self, line: int) -> int:
        """Character offset where 1-based ``line`` starts (len(text) past the last line)."""
        if line < 1:
            return 0
        return self._starts[line - 1] if line <= len(self._starts) else len(self.text)

    def line_text(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""

    def find_line(self, *needles: str, default: int = 1) -> int:
        """Line of the first needle found verbatim or in JSON-escaped form."""
        for needle in needles:
            if not needle:
                continue
            candidates = [
                needle,
                json.dumps(needle, ensure_ascii=False)[1:-1],
                json.dumps(needle)[1:-1],
            ]
            for cand in candidates:
                idx = self.text.find(cand)
                if idx >= 0:
                    return self.position(idx)[0]
        return default

    @cached_property
    def data(self) -> Any:
        """Parsed JSON / JSONC / YAML / TOML content, or None."""
        text = self.text.lstrip("\ufeff")
        sniff_json = not (self.is_markdown or self.suffix in YAML_SUFFIXES or self.suffix == ".toml")
        if self.suffix in JSON_SUFFIXES or (sniff_json and text.lstrip()[:1] in ("{", "[")):
            for candidate in (text, _strip_jsonc(text)):
                try:
                    return json.loads(candidate)
                except ValueError:
                    continue
            return None
        if self.suffix in YAML_SUFFIXES and _yaml is not None:
            try:
                return _yaml.safe_load(text)
            except Exception:  # noqa: BLE001 - any YAML error just means "unparsed"
                return None
        if self.suffix == ".toml":
            try:
                return tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                return None
        return None

    @cached_property
    def frontmatter(self) -> tuple[str, int] | None:
        """(body, first line number) of a leading YAML front matter block."""
        if not self.is_markdown:
            return None
        stripped = self.text.lstrip("\ufeff")
        offset = len(self.text) - len(stripped)
        m = _FRONTMATTER_RE.match(stripped)
        if not m:
            return None
        return m.group(1), self.position(offset + m.start(1))[0]

    def frontmatter_fields(self) -> Iterator[tuple[str, str, int]]:
        """Yield (key, value, line) for prompt-like keys in front matter (no YAML dependency)."""
        fm = self.frontmatter
        if not fm:
            return
        body, first = fm
        lines = body.split("\n")
        i = 0
        while i < len(lines):
            m = _FM_KEY_RE.match(lines[i].rstrip("\r"))
            if not m:
                i += 1
                continue
            key, value, start = m.group(1).lower(), m.group(2).strip(), first + i
            if value in ("", "|", ">", "|-", ">-", "|+", ">+"):
                block: list[str] = []
                i += 1
                while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                    if lines[i].strip():
                        block.append(lines[i].strip())
                    i += 1
                yield key, " ".join(block), start
                continue
            yield key, value.strip("\"'"), start
            i += 1


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments (outside strings) and trailing commas."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


MAX_WALK_DEPTH = 40
MAX_WALK_NODES = 200_000


def walk(data: Any, path: tuple[Any, ...] = (), depth: int = 0) -> Iterator[tuple[tuple[Any, ...], Any]]:
    """Depth-first walk over nested dict/list structures yielding (path, value).

    Each dict/list object is expanded only once. YAML anchors/aliases make one object
    reachable through many paths, so a few hundred bytes of nested aliases ("billion
    laughs") would otherwise take ~10^9 steps. A hard node budget backs this up.
    """
    seen: set[int] = set()
    budget = [MAX_WALK_NODES]

    def _walk(node: Any, node_path: tuple[Any, ...], node_depth: int) -> Iterator[tuple[tuple[Any, ...], Any]]:
        if node_depth > MAX_WALK_DEPTH or budget[0] <= 0:
            return
        budget[0] -= 1
        if isinstance(node, (dict, list)):
            if id(node) in seen:
                return
            seen.add(id(node))
        yield node_path, node
        if isinstance(node, dict):
            for k, v in node.items():
                yield from _walk(v, node_path + (k,), node_depth + 1)
        elif isinstance(node, list):
            for idx, v in enumerate(node):
                yield from _walk(v, node_path + (idx,), node_depth + 1)

    yield from _walk(data, path, depth)
