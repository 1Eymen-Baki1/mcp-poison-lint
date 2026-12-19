"""SARIF v2.1.0 output for GitHub Code Scanning and other SARIF viewers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .. import REPO_URL
from ..models import ScanReport, Severity
from ..rules import ALL_RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = REPO_URL

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
# GitHub maps security-severity to critical (>=9.0), high (7.0-8.9), medium (4.0-6.9), low (<4.0).
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0"}


def _root_uri(target: str) -> str:
    p = Path(target).resolve()
    if p.is_file():
        p = p.parent
    uri = p.as_uri()
    return uri if uri.endswith("/") else uri + "/"


def render(report: ScanReport) -> str:
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for i, rule in enumerate(ALL_RULES):
        index[rule.id] = i
        rules.append(
            {
                "id": rule.id,
                "name": "".join(ch for ch in rule.title.title() if ch.isalnum()),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation, "markdown": f"**Fix:** {rule.remediation}"},
                "defaultConfiguration": {"level": _LEVEL[rule.severity]},
                "properties": {
                    "tags": ["security", rule.category],
                    "security-severity": _SECURITY_SEVERITY[rule.severity],
                    "precision": {"high": "high", "medium": "medium", "low": "low"}[rule.confidence.value],
                },
            }
        )

    results = []
    for f in report.findings:
        message = f"{f.title}: {f.evidence}"
        if f.context:
            message += " | context: " + "; ".join(f.context)
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": index.get(f.rule_id, 0),
                "level": _LEVEL[f.severity],
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": max(f.line, 1), "startColumn": max(f.column, 1)},
                        }
                    }
                ],
                "partialFingerprints": {"mcpPoisonLint/v1": f.fingerprint},
                "properties": {
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                },
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-poison-lint",
                        "version": report.version,
                        "semanticVersion": report.version,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": _root_uri(report.target)}},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not report.errors,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": e}} for e in report.errors
                        ]
                        + [{"level": "note", "message": {"text": f"skipped {s}"}} for s in report.skipped],
                    }
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
