"""GitHub Actions workflow commands: findings appear as annotations on the PR diff.

Unlike the SARIF upload, this needs no Code Scanning (GitHub Advanced Security on private repositories)
and no extra permissions. GitHub shows at most 10 error and 10 warning annotations per step and 50 per
job; the remaining findings stay in the log.
"""

from __future__ import annotations

import os
from pathlib import Path

from ..models import ScanReport, Severity
from ..rules.base import visible

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "notice"}


def _data(text: str) -> str:
    # Scanned text is untrusted: a raw newline would start a new workflow command (::add-mask::, ...).
    return visible(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _prop(text: str) -> str:
    return _data(text).replace(":", "%3A").replace(",", "%2C")


def _workspace_path(target: str, file: str) -> str:
    """Path of a finding relative to the workspace, which is what GitHub matches annotations against."""
    base = Path(target)
    full = (base.parent if base.is_file() else base) / file
    workspace = Path(os.environ.get("GITHUB_WORKSPACE") or Path.cwd())
    try:
        return full.resolve().relative_to(workspace.resolve()).as_posix()
    except ValueError:
        return full.as_posix()


def render(report: ScanReport) -> str:
    out: list[str] = []
    for f in report.findings:
        props = [
            f"file={_prop(_workspace_path(report.target, f.file))}",
            f"line={max(f.line, 1)}",
            f"col={max(f.column, 1)}",
            f"title={_prop(f'{f.rule_id} {f.severity.label}: {f.title}')}",
        ]
        message = f"{f.evidence}\n\nConfidence: {f.confidence.value}"
        for note in f.context:
            message += f"\nContext: {note}"
        message += f"\nFix: {f.remediation}"
        out.append(f"::{_LEVEL[f.severity]} {','.join(props)}::{_data_multiline(message)}")
    for item in report.skipped:
        out.append(f"::notice title=mcp-poison-lint skipped a file::{_data(item)}")
    for err in report.errors:
        out.append(f"::warning title=mcp-poison-lint error::{_data(err)}")
    verdict = "PASS" if report.passed else "FAIL"
    out.append(
        f"mcp-poison-lint {report.version}: {len(report.findings)} finding(s) in {len(report.files_scanned)} file(s), "
        f"{verdict} (fail-on: {report.fail_on.value})"
    )
    return "\n".join(out) + "\n"


def _data_multiline(text: str) -> str:
    """Escape each line on its own; the newlines we add ourselves are encoded as %0A."""
    return "%0A".join(_data(line) for line in text.split("\n"))
