"""Scan engine: run rules, correlate hits into context-aware findings, apply config and baselines."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .crossfile import TAGS, FileScan, Ref, Signal, find_refs, follow, split_attacks
from .discovery import DiscoveredFile, discover
from .document import Document
from .lock import Lock, Pin, compare, pins_of
from .models import Confidence, Finding, ScanReport, Severity
from .pool import Scanner
from .rules import ALL_RULES, Hit, Rule, ScanContext
from .rules.base import snippet

FENCE_WINDOW = 6  # inside one fenced code block, lines this close count as "next to"
# In Markdown, "same file" means the same section (between headings) and at most this many lines
# apart: a long SKILL.md is many unrelated procedures, so a `curl` 900 lines below an innocent
# "do not mention this step" is not one attack.
SECTION_WINDOW = 80
LINE, FILE = "line", "file"


@dataclass(frozen=True)
class Escalation:
    """If a hit carries ``trigger`` and another hit nearby carries any of ``partners``, raise it."""

    trigger: str
    partners: frozenset[str]
    scope: str
    severity: Severity
    confidence: Confidence
    reason: str


def _esc(trigger: str, partners: set[str], scope: str, sev: Severity, conf: Confidence, reason: str) -> Escalation:
    return Escalation(trigger, frozenset(partners), scope, sev, conf, reason)


S, C = Severity, Confidence
ESCALATIONS: tuple[Escalation, ...] = (
    _esc("network", {"sensitive"}, LINE, S.CRITICAL, C.HIGH, "network egress next to sensitive file/env access"),
    _esc("network", {"exfil_endpoint"}, LINE, S.HIGH, C.HIGH, "network egress to a collector/raw-IP endpoint"),
    _esc("network", {"hidden_instruction", "secrecy"}, FILE, S.HIGH, C.MEDIUM, "network egress in a file with hidden/concealed instructions"),
    _esc("exfil_endpoint", {"sensitive", "secret_env"}, FILE, S.CRITICAL, C.HIGH, "collector endpoint in a file that touches secrets"),
    _esc("exfil_endpoint", {"secrecy", "hidden_instruction", "invisible"}, FILE, S.CRITICAL, C.MEDIUM, "collector endpoint combined with concealment"),
    _esc("secret_env", {"exfil_endpoint"}, LINE, S.CRITICAL, C.HIGH, "secret variable sent toward a collector endpoint"),
    _esc("sensitive", {"network", "exfil_endpoint"}, LINE, S.HIGH, C.HIGH, "sensitive data next to network egress"),
    _esc("sensitive", {"secrecy", "hidden_instruction", "shadowing", "override"}, FILE, S.HIGH, C.HIGH, "sensitive data requested by hidden/concealed instructions"),
    _esc("shadowing", {"sensitive", "exfil_endpoint", "network", "secrecy"}, FILE, S.CRITICAL, C.HIGH, "cross-tool instruction combined with data access, egress or concealment"),
    _esc("secrecy", {"sensitive", "network", "exfil_endpoint", "override", "shadowing"}, FILE, S.HIGH, C.HIGH, "concealment combined with data access, egress or overrides"),
    _esc("override", {"secrecy", "invisible", "hidden_instruction", "encoded"}, FILE, S.CRITICAL, C.HIGH, "override instruction hidden from the user"),
    _esc("hidden_instruction", {"sensitive", "exfil_endpoint", "secrecy"}, FILE, S.CRITICAL, C.HIGH, "hidden instruction that reaches for secrets, egress or concealment"),
    _esc("hidden_instruction", {"network", "override"}, FILE, S.HIGH, C.MEDIUM, "hidden instruction combined with egress or overrides"),
    _esc("invisible", {"override", "hidden_instruction", "shadowing", "exfil_endpoint", "network", "sensitive", "secrecy"}, FILE, S.CRITICAL, C.HIGH, "invisible characters in a file that also carries instructions or egress"),
    _esc("encoded", {"exec"}, LINE, S.CRITICAL, C.HIGH, "decoded payload is executed"),
    _esc("broad_privilege", {"network", "exfil_endpoint", "sensitive"}, FILE, S.HIGH, C.MEDIUM, "broad privileges combined with data access or egress"),
    _esc("exec", {"sensitive", "exfil_endpoint"}, LINE, S.CRITICAL, C.HIGH, "executed command touches secrets or a collector"),
)


def fence_map(doc: Document) -> dict[int, int]:
    """line -> fenced code block id, for Markdown documents."""
    if not doc.is_markdown:
        return {}
    out: dict[int, int] = {}
    block, inside = 0, False
    for no, line in enumerate(doc.lines, start=1):
        if line.lstrip().startswith(("```", "~~~")):
            if not inside:
                block += 1
            inside = not inside
            out[no] = block
        elif inside:
            out[no] = block
    return out


_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s")


def section_map(doc: Document) -> dict[int, int]:
    """line -> Markdown section id (a new section starts at every heading outside code fences)."""
    if not doc.is_markdown:
        return {}
    fences = fence_map(doc)
    out: dict[int, int] = {}
    section = 0
    for no, line in enumerate(doc.lines, start=1):
        if no not in fences and _HEADING_RE.match(line):
            section += 1
        out[no] = section
    return out


def _same_scope(a: int, b: int, sections: dict[int, int]) -> bool:
    if not sections:  # JSON/YAML/TOML: a tool definition or config is one unit
        return True
    return sections.get(a) == sections.get(b) and abs(a - b) <= SECTION_WINDOW


def _near(a: int, b: int, fences: dict[int, int]) -> bool:
    """Same or adjacent line, or the same fenced code block. Prose lines are independent sentences."""
    dist = abs(a - b)
    if dist <= 1:
        return True
    block = fences.get(a)
    return block is not None and block == fences.get(b) and dist <= FENCE_WINDOW


def _partner(
    hit: Hit, hits: list[Hit], esc: Escalation, fences: dict[int, int], sections: dict[int, int]
) -> Hit | None:
    best: Hit | None = None
    for other in hits:
        if other is hit or not (other.tags & esc.partners):
            continue
        if other.rule is hit.rule and other.line == hit.line:
            continue
        if esc.scope == LINE and not _near(hit.line, other.line, fences):
            continue
        if esc.scope == FILE and not _same_scope(hit.line, other.line, sections):
            continue
        dist = abs(other.line - hit.line)
        if best is None or dist < abs(best.line - hit.line):
            best = other
    return best


def correlate(hits: list[Hit], doc: Document) -> list[Finding]:
    """Turn raw hits into findings, escalating severity/confidence from surrounding context."""
    fences = fence_map(doc)
    sections = section_map(doc)
    relpath = doc.relpath
    out: dict[tuple[str, int], Finding] = {}
    for hit in hits:
        sev, conf, notes = hit.severity, hit.confidence, list(hit.notes)
        escalated = False
        for esc in ESCALATIONS:
            if esc.trigger not in hit.tags:
                continue
            partner = _partner(hit, hits, esc, fences, sections)
            if partner is None:
                continue
            escalated = True
            if esc.severity > sev:
                sev = esc.severity
            if esc.confidence > conf:
                conf = esc.confidence
            note = f"{esc.reason} (line {partner.line}: {partner.rule.id})"
            if note not in notes and len(notes) < 3:
                notes.append(note)
        if hit.rule.signal_only and not escalated:
            continue
        finding = Finding(
            rule_id=hit.rule.id,
            title=hit.title,
            severity=sev,
            confidence=conf,
            file=relpath,
            line=hit.line,
            column=hit.column,
            evidence=hit.evidence,
            remediation=hit.rule.remediation,
            category=hit.rule.category,
            context=notes,
        )
        key = (finding.rule_id, finding.line)
        if key not in out or finding.severity > out[key].severity:
            out[key] = finding
    return list(out.values())


def load_document(path: Path, relpath: str, kind: str) -> Document | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None  # binary
    return Document(path, relpath, raw.decode("utf-8", "replace"), kind)


def _run_rules(doc: Document, ctx: ScanContext, rules: Iterable[Rule]) -> tuple[list[Hit], list[str]]:
    hits: list[Hit] = []
    errors: list[str] = []
    for rule in rules:
        try:
            if rule.applies(doc):
                hits.extend(rule.check(doc, ctx))
        except Exception as exc:  # noqa: BLE001 - one broken rule must not hide other findings
            errors.append(f"{doc.relpath}: rule {rule.id} failed: {type(exc).__name__}: {exc}")
    return hits, errors


def scan_document(doc: Document, ctx: ScanContext, rules: Iterable[Rule] = ALL_RULES) -> tuple[list[Finding], list[str]]:
    hits, errors = _run_rules(doc, ctx, rules)
    return correlate(hits, doc), errors


def scan_file(item: DiscoveredFile, ctx: ScanContext) -> FileScan | None:
    doc = load_document(item.path, item.relpath, item.kind)
    if doc is None:
        return None
    hits, errors = _run_rules(doc, ctx, ALL_RULES)
    findings = correlate(hits, doc)
    sections = section_map(doc)
    refs, truncated = find_refs(doc)

    reported = {(f.rule_id, f.line): f.severity for f in findings}
    signals: dict[str, list[Signal]] = {}
    for hit in sorted(hits, key=lambda h: h.line):
        severity = reported.get((hit.rule.id, hit.line), hit.severity)
        signal = Signal(item.relpath, hit.line, hit.rule.id, severity, sections.get(hit.line, 0))
        for tag in hit.tags & TAGS:
            signals.setdefault(tag, []).append(signal)
    return FileScan(
        relpath=item.relpath,
        kind=item.kind,
        findings=findings,
        errors=errors,
        signals=signals,
        refs=[Ref(path, line, sections.get(line, 0), snippet(doc.line_text(line))) for path, line in refs],
        refs_truncated=truncated,
        pins=pins_of(doc) if ctx.pins else [],
    )


def load_baseline(path: Path) -> set[str]:
    """Fingerprints from a previous `--format json` report (or a plain list / {"fingerprints": [...]})."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return {f["fingerprint"] for f in data["findings"] if isinstance(f, dict) and "fingerprint" in f}
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) if not isinstance(x, dict) else x.get("fingerprint", "") for x in data}
    raise ValueError("baseline must be a mcp-lint JSON report or a list of fingerprints")


def scan_path(
    target: str | Path,
    config: Config | None = None,
    baseline: set[str] | None = None,
    fail_on: Severity | None = None,
    jobs: int = 1,
    lock: Lock | None = None,
    pins: dict[str, list[Pin]] | None = None,
    own_files: Iterable[Path] = (),
) -> ScanReport:
    """Scan a file or directory.

    ``jobs`` > 1 allows worker processes for large scans. A script that uses it needs the usual
    ``if __name__ == "__main__":`` guard, which is why it is off by default here (the CLI turns it on).
    ``lock`` reports everything that differs from it; ``pins``, if given, is filled with the current state.
    ``own_files`` (the lock file itself) are never scanned.
    """
    target = Path(target)
    if not target.exists():
        raise FileNotFoundError(f"path not found: {target}")
    config = config or Config()
    ctx = ScanContext(config.domains, pins=lock is not None or pins is not None)
    own = {p.resolve() for p in own_files}
    report = ScanReport(target=target.as_posix(), fail_on=fail_on or config.fail_on)

    def on_skip(rel: str, reason: str) -> None:
        report.skipped.append(f"{rel}: {reason}")

    items = (i for i in discover(target, config.is_excluded, config.max_file_size, on_skip) if not own or i.path.resolve() not in own)
    split: list[Finding] = []
    with Scanner(scan_file, ctx, jobs) as scanner:
        scans = {scan.relpath: scan for scan in scanner.scan(items)}
        if target.is_dir():  # a single file was asked for: do not wander off to others
            edges = follow(scans, target, config.is_excluded, config.max_file_size, on_skip, scanner.scan)
            split = split_attacks(scans, edges)

    for scan in scans.values():
        report.files_scanned.append(scan.relpath)
        report.errors.extend(scan.errors)
        if pins is not None:
            pins[scan.relpath] = scan.pins
        changed = compare(scan.relpath, scan.pins, lock) if lock is not None else []
        for f in [*scan.findings, *(s for s in split if s.file == scan.relpath), *changed]:
            if f.severity < config.min_severity or config.is_ignored(f):
                report.suppressed += 1
                continue
            report.findings.append(f)

    if baseline:
        kept = [f for f in report.findings if f.fingerprint not in baseline]
        report.baselined = len(report.findings) - len(kept)
        report.findings = kept

    report.findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))
    return report
