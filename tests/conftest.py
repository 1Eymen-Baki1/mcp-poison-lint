from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_poison_lint.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
POISONED = FIXTURES / "poisoned_mcp"
CLEAN = FIXTURES / "clean_skill"


@pytest.fixture
def run(capsys):
    """Run the CLI in-process and return (exit_code, stdout, stderr)."""

    def _run(*args: str) -> tuple[int, str, str]:
        code = main([str(a) for a in args])
        out, err = capsys.readouterr()
        return code, out, err

    return _run


@pytest.fixture
def scan_json(run):
    """Scan and return (exit_code, parsed JSON report)."""

    def _scan(path: Path, *extra: str) -> tuple[int, dict]:
        code, out, err = run("scan", path, "--format", "json", *extra)
        assert out, err
        return code, json.loads(out)

    return _scan


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path
