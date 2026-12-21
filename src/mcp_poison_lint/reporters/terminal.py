"""Human-readable terminal report (ASCII only, optional ANSI colour)."""

from __future__ import annotations

from ..models import ScanReport, Severity
from ..rules.base import visible

_STYLE = {
    Severity.CRITICAL: "1;97;41",
    Severity.HIGH: "1;31",
    Severity.MEDIUM: "1;33",
    Severity.LOW: "36",
}


def render(report: ScanReport, color: bool = False) -> str:
    def c(text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if color else text

    # Every string below may come from the scanned tree (file names can contain ESC on POSIX),
    # so it is passed through visible() before it reaches the terminal.
    safe = visible
    out: list[str] = []
    out.append(f"{c('mcp-poison-lint', '1')} {report.version}  target: {safe(report.target)}")
    out.append(
        f"Scanned {len(report.files_scanned)} file(s) | {len(report.findings)} finding(s) | "
        f"{report.suppressed} suppressed | {report.baselined} baselined"
    )
    out.append("")

    findings = report.findings
    if not findings:
        out.append(c("No findings.", "32"))
    else:
        locs = [safe(f.location) for f in findings]
        loc_w = min(max(len(x) for x in locs + ["LOCATION"]), 48)
        header = f"  {'SEVERITY':<9} {'CONF':<7} {'RULE':<12} {'LOCATION':<{loc_w}}  TITLE"
        out.append(c(header, "1"))
        out.append("  " + "-" * (len(header) - 2 + 10))
        for f, loc in zip(findings, locs):
            if len(loc) > loc_w:
                loc = "..." + loc[-(loc_w - 3):]
            sev = c(f"{f.severity.label:<9}", _STYLE[f.severity])
            out.append(f"  {sev} {f.confidence.value:<7} {f.rule_id:<12} {loc:<{loc_w}}  {safe(f.title)}")
        out.append("")
        out.append(c("Details", "1"))
        for f in findings:
            out.append(f"{c('[' + f.severity.label + ']', _STYLE[f.severity])} {f.rule_id}  {safe(f.title)}")
            out.append(f"    at        {safe(f.file)}:{f.line}:{f.column}")
            out.append(f"    evidence  {safe(f.evidence)}")
            for note in f.context:
                out.append(f"    context   {safe(note)}")
            out.append(f"    fix       {safe(f.remediation)}")
            out.append("")
        out.append(c(f"Run `mcp-lint explain {findings[0].rule_id}` for what a rule looks for.", "1"))
        out.append("")

    for item in report.skipped:
        out.append(c(f"skipped: {safe(item)}", "33"))
    for err in report.errors:
        out.append(c(f"error: {safe(err)}", "33"))

    counts = report.counts()
    summary = "  ".join(f"{k}: {v}" for k, v in counts.items())
    out.append(f"Summary: {summary}")
    if report.passed:
        out.append(c(f"Result: PASS (fail-on: {report.fail_on.value})", "1;32"))
    else:
        n = sum(1 for f in findings if f.severity >= report.fail_on)
        out.append(c(f"Result: FAIL - {n} finding(s) at or above '{report.fail_on.value}'", "1;31"))
    return "\n".join(out) + "\n"
