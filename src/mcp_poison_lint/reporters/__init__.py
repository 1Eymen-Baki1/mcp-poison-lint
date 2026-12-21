"""Output formats."""

from __future__ import annotations

from ..models import ScanReport
from . import github_rep, json_rep, md_rep, sarif_rep, terminal

FORMATS = ("terminal", "json", "md", "sarif", "github")


def render(report: ScanReport, fmt: str, color: bool = False) -> str:
    if fmt == "terminal":
        return terminal.render(report, color=color)
    if fmt == "json":
        return json_rep.render(report)
    if fmt == "md":
        return md_rep.render(report)
    if fmt == "sarif":
        return sarif_rep.render(report)
    if fmt == "github":
        return github_rep.render(report)
    raise ValueError(f"unknown format {fmt!r}")


__all__ = ["FORMATS", "render"]
