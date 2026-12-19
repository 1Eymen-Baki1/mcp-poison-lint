"""Regenerate the generated parts of README.md from a real run.

Replaces the blocks between these markers:
    <!-- example-terminal:start/end -->  `mcp-lint scan examples/poisoned_tool --no-color`
    <!-- example-md:start/end -->        `mcp-lint scan examples/poisoned_tool --format md`
    <!-- rules-table:start/end -->       rule table from the registry

Usage (from the repository root):  python scripts/update_readme.py [--check]
"""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcp_poison_lint.cli import main  # noqa: E402
from mcp_poison_lint.rules import ALL_RULES  # noqa: E402

EXAMPLE = "examples/poisoned_tool"


def run_cli(*args: str) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(["scan", EXAMPLE, *args])
    return buf.getvalue()


def rules_table() -> str:
    rows = ["| Rule | Default | What it catches |", "|---|---|---|"]
    for r in ALL_RULES:
        default = "signal" if r.signal_only else r.severity.value
        rows.append(f"| `{r.id}` {r.title} | {default} | {r.description.replace('|', chr(92) + '|')} |")
    return "\n".join(rows)


def blocks() -> dict[str, str]:
    return {
        "example-terminal": "```text\n" + run_cli("--no-color") + "```",
        "example-md": "```markdown\n" + run_cli("--format", "md") + "```",
        "rules-table": rules_table(),
    }


def render(readme: str) -> str:
    for name, body in blocks().items():
        start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
        i, j = readme.index(start) + len(start), readme.index(end)
        readme = readme[:i] + "\n" + body + "\n" + readme[j:]
    return readme


def main_() -> int:
    import os

    os.chdir(ROOT)  # the example path in the output is relative to the repo root
    path = ROOT / "README.md"
    current = path.read_text(encoding="utf-8")
    updated = render(current)
    if "--check" in sys.argv:
        if updated != current:
            print("README.md is out of date: run python scripts/update_readme.py", file=sys.stderr)
            return 1
        print("README.md is up to date")
        return 0
    path.write_text(updated, encoding="utf-8", newline="\n")
    print("README.md updated" if updated != current else "README.md already up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_())
