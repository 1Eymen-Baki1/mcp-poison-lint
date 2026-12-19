"""GitHub-flavoured Markdown report, ready to paste into a PR comment or job summary."""

from __future__ import annotations

import html

from ..models import ScanReport, Severity
from ..rules.base import visible

_ICON = {
    Severity.CRITICAL: "\U0001f534",  # red circle
    Severity.HIGH: "\U0001f7e0",  # orange circle
    Severity.MEDIUM: "\U0001f7e1",  # yellow circle
    Severity.LOW: "\U0001f535",  # blue circle
}


def _code(text: str) -> str:
    """Inline code that is safe inside tables (no backtick or pipe breakage)."""
    return "<code>" + html.escape(visible(text), quote=False).replace("|", "&#124;") + "</code>"


def _cell(text: str) -> str:
    return html.escape(visible(text), quote=False).replace("|", "&#124;")


def render(report: ScanReport) -> str:
    out: list[str] = ["## mcp-poison-lint report", ""]
    counts = report.counts()
    if report.passed:
        out.append(f"**Result:** \u2705 PASS (fail-on: `{report.fail_on.value}`)")
    else:
        n = sum(1 for f in report.findings if f.severity >= report.fail_on)
        out.append(f"**Result:** \u274c FAIL \u2014 {n} finding(s) at or above `{report.fail_on.value}`")
    out.append("")
    out.append(
        f"Scanned **{len(report.files_scanned)}** file(s) \u00b7 **{len(report.findings)}** finding(s) \u00b7 "
        + " \u00b7 ".join(f"{_ICON[Severity(k)]} {k}: {v}" for k, v in counts.items())
        + f" \u00b7 {report.suppressed} suppressed \u00b7 {report.baselined} baselined"
    )
    out.append("")

    if report.skipped:
        out.append("<details><summary>Skipped files</summary>")
        out.append("")
        out.extend(f"- {_code(item)}" for item in report.skipped)
        out.append("")
        out.append("</details>")
        out.append("")

    if not report.findings:
        out.append("No findings. \U0001f389")
        out.append("")
        out.append(f"<sub>mcp-poison-lint {report.version} \u00b7 static analysis only, nothing was executed</sub>")
        return "\n".join(out) + "\n"

    out.append("| Severity | Confidence | Rule | Location | Finding |")
    out.append("|---|---|---|---|---|")
    for f in report.findings:
        out.append(
            f"| {_ICON[f.severity]} **{f.severity.label}** | {f.confidence.value} | `{f.rule_id}` "
            f"| {_code(f.location)} | {_cell(f.title)} |"
        )
    out.append("")
    out.append("<details>")
    out.append("<summary>Evidence and remediation</summary>")
    out.append("")
    for f in report.findings:
        out.append(f"#### {_ICON[f.severity]} {f.severity.label} \u00b7 `{f.rule_id}` \u00b7 {_cell(f.title)}")
        out.append("")
        out.append(f"- **Location:** {_code(f'{f.file}:{f.line}:{f.column}')}")
        out.append(f"- **Confidence:** {f.confidence.value}")
        out.append(f"- **Evidence:** {_code(f.evidence)}")
        for note in f.context:
            out.append(f"- **Context:** {_cell(note)}")
        out.append(f"- **Fix:** {_cell(f.remediation)}")
        out.append("")
    out.append("</details>")
    out.append("")
    out.append(f"<sub>mcp-poison-lint {report.version} \u00b7 static analysis only, nothing was executed</sub>")
    return "\n".join(out) + "\n"
