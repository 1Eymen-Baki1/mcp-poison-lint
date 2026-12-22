"""Record approved tool definitions, server entries and prompts, and report what changed since.

A "rug pull" is a tool that is harmless when you approve it and poisoned later. ``mcp-lint pin``
writes a lock file with a hash of everything the scan reads; ``mcp-lint scan --lock`` compares.
Server entries are stored as hashes only, because they often hold tokens.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .document import Document, walk
from .models import Finding
from .rules.base import visible
from .rules.lock import CHANGED, UNPINNED
from .rules.privileges import iter_servers

LOCK_VERSION = 1
MAX_TEXT = 4000  # characters of a tool description kept to show what changed
_SCHEMA_KEYS = ("inputSchema", "input_schema", "parameters")


@dataclass(frozen=True)
class Pin:
    kind: str  # "file", "tool" or "server"
    name: str
    sha256: str
    line: int
    text: str = ""  # tool description

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}" if self.name else self.kind


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _hash_data(data: Any) -> str:
    return _hash(json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str))


def _tools(data: Any) -> Iterator[dict[str, Any]]:
    for path, node in walk(data):
        if isinstance(node, dict) and isinstance(node.get("name"), str):
            in_tools = len(path) >= 2 and path[-2] == "tools" and isinstance(path[-1], int)
            if in_tools or any(isinstance(node.get(k), dict) for k in _SCHEMA_KEYS):
                yield node


def pins_of(doc: Document) -> list[Pin]:
    """The whole file, plus one pin per tool and server in JSON and TOML.

    YAML is pinned per file only, so a lock does not depend on whether PyYAML is installed.
    """
    pins = [Pin("file", "", _hash(doc.text.lstrip("\ufeff").replace("\r\n", "\n")), 1)]
    if doc.is_markdown or doc.suffix in (".yaml", ".yml") or doc.data is None:
        return pins
    count: dict[tuple[str, str], int] = {}

    def add(kind: str, name: str, data: Any, line: int, text: str = "") -> None:
        n = count[(kind, name)] = count.get((kind, name), 0) + 1
        pins.append(Pin(kind, name if n == 1 else f"{name}#{n}", _hash_data(data), line, text))

    try:
        for tool in _tools(doc.data):
            text = tool.get("description")
            text = text if isinstance(text, str) else ""
            add("tool", tool["name"], tool, doc.find_line(text[:60], f'"{tool["name"]}"'), text[:MAX_TEXT])
        for name, cfg in iter_servers(doc.data):
            add("server", name, cfg, doc.find_line(f'"{name}"', name))
    except RecursionError:  # absurdly nested: the hash of the whole file still covers it
        del pins[1:]
    return pins


Lock = dict[str, dict[str, dict[str, str]]]  # file -> pin key -> {"sha256", "text"}


def dump_lock(pins: dict[str, list[Pin]]) -> str:
    files = {
        rel: {p.key: {"sha256": p.sha256, **({"text": p.text} if p.text else {})} for p in items}
        for rel, items in sorted(pins.items())
    }
    # ASCII only: hidden characters in a description stay visible in a diff of the lock file.
    return json.dumps({"tool": "mcp-poison-lint", "lock_version": LOCK_VERSION, "files": files}, indent=2) + "\n"


def load_lock(path: Path) -> Lock:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("lock_version") != LOCK_VERSION or not isinstance(data.get("files"), dict):
        raise ValueError(f"not a lock file written by `mcp-lint pin` (lock_version {LOCK_VERSION})")
    for items in data["files"].values():
        if not isinstance(items, dict) or not all(isinstance(v, dict) and isinstance(v.get("sha256"), str) for v in items.values()):
            raise ValueError("damaged lock file")
    return data["files"]


def _diff(old: str, new: str, width: int = 70) -> str:
    """Both texts around the first difference."""
    i = next((n for n, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
    start = max(0, i - 20)

    def cut(text: str) -> str:
        piece = " ".join(text[start : start + width].split())
        return visible(("..." if start else "") + piece + ("..." if start + width < len(text) else ""))

    return f'was "{cut(old)}", now "{cut(new)}"'


def compare(rel: str, pins: list[Pin], lock: Lock) -> list[Finding]:
    """Findings for everything in one file that is not exactly as it was pinned."""
    known = lock.get(rel)
    if known is None:
        return [UNPINNED.finding(rel, 1, "file is not in the lock file")]
    out: list[Finding] = []
    whole, parts = pins[0], pins[1:]
    if known.get(whole.key, {}).get("sha256") == whole.sha256:
        return []
    for pin in parts:
        old = known.get(pin.key)
        label = f"{pin.kind} `{visible(pin.name)}`"
        if old is None:
            out.append(UNPINNED.finding(rel, pin.line, f"{label} is not in the lock file"))
        elif old["sha256"] != pin.sha256:
            before = old.get("text", "")
            if before != pin.text:
                detail = f"description {_diff(before, pin.text)}"
            else:
                detail = "definition changed" if pin.kind == "tool" else "command, arguments, URL or environment changed"
            out.append(CHANGED.finding(rel, pin.line, f"{label}: {detail}"))
    if not out:
        # Also when a tool was only removed: another edit in the same file must not hide behind it.
        removed = [k for k in known if k not in {p.key for p in pins}]
        note = f" (removed: {', '.join(removed[:5])})" if removed else ""
        out.append(CHANGED.finding(rel, 1, "file content changed" + note))
    return out
