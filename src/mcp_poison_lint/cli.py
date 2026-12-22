"""Command line interface: `mcp-lint scan`, `mcp-lint init-config`, `mcp-lint rules`."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path, PureWindowsPath

from . import __version__
from .config import TEMPLATE, Config, ConfigError
from .engine import load_baseline, scan_path
from .lock import Pin, dump_lock, load_lock
from .models import Severity
from .pool import auto_jobs
from .reporters import FORMATS, render

SEVERITIES = [s.value for s in Severity]
COMMAND_NAMES = ("mcp-lint", "mcp-poison-lint")
LOCK_NAME = "mcp-lint.lock.json"
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:  # pragma: no cover - Windows only
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:  # noqa: BLE001
        pass


def _utf8_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _prog_name() -> str:
    """Show the name the user actually typed (both console scripts run the same code).

    PureWindowsPath splits on both "/" and "\\", so a Windows launcher path is parsed the
    same way on every OS (plain Path on POSIX treats "C:\\...\\mcp-lint.exe" as one name).
    Anything else (``python -m mcp_poison_lint`` -> ``__main__.py``) falls back to mcp-lint.
    """
    argv0 = sys.argv[0] if sys.argv and sys.argv[0] else ""
    invoked = PureWindowsPath(argv0).name.lower()
    for suffix in (".exe", "-script.pyw", "-script.py"):
        invoked = invoked.removesuffix(suffix)
    return invoked if invoked in COMMAND_NAMES else "mcp-lint"


def version_string() -> str:
    from .document import yaml_available

    yaml = "available" if yaml_available() else "not installed (pip install 'mcp-poison-lint[yaml]')"
    return f"mcp-poison-lint {__version__} (Python {sys.version.split()[0]}, PyYAML: {yaml})"


def _jobs(value: str) -> int:
    jobs = int(value)
    if not 0 <= jobs <= 61:  # the Windows limit for process pools
        raise argparse.ArgumentTypeError("must be between 0 and 61")
    return jobs


def build_parser(prog: str | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog or _prog_name(),
        description="Statically scan MCP server configs, SKILL.md / agent prompts and tool definitions for "
        "prompt poisoning, tool shadowing, hidden characters and secret exfiltration. Nothing is executed.",
    )
    parser.add_argument("--version", action="version", version=version_string())
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.required = True

    scan = sub.add_parser("scan", help="scan a file or directory", description="Scan a file or directory.")
    scan.add_argument("path", nargs="?", type=Path, default=Path("."), help="file or directory to scan (default: .)")
    scan.add_argument("-f", "--format", choices=FORMATS, default="terminal", help="output format (default: terminal)")
    scan.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        help="exit 1 if a finding at or above this severity remains (default: config value or 'high')",
    )
    scan.add_argument("-c", "--config", type=Path, help="config file (never auto-loaded from the scanned, untrusted directory)")
    scan.add_argument("--baseline", type=Path, help="JSON report of known findings to suppress")
    scan.add_argument("--lock", type=Path, help="lock file from `pin`: report everything that changed or was added since")
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file instead of stdout")
    scan.add_argument("--min-severity", choices=SEVERITIES, default=None, help="hide findings below this severity")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    scan.add_argument("-j", "--jobs", type=_jobs, default=0, metavar="N", help="worker processes for large scans (default: automatic, 1: off)")

    pin = sub.add_parser(
        "pin",
        help="approve the current tools, servers and prompts (writes a lock file)",
        description="Record a hash of every tool, server entry, skill and prompt. `scan --lock` then reports changes.",
    )
    pin.add_argument("path", nargs="?", type=Path, default=Path("."), help="file or directory to pin (default: .)")
    pin.add_argument("-o", "--output", type=Path, default=Path(LOCK_NAME), help=f"where to write (default: ./{LOCK_NAME})")
    pin.add_argument("-c", "--config", type=Path, help="config file, use the same one for scan")
    pin.add_argument("--force", action="store_true", help="replace an existing lock file, approving all changes")

    init = sub.add_parser("init-config", help="write a commented .mcp-lint.toml")
    init.add_argument("--path", type=Path, default=Path(".mcp-lint.toml"), help="where to write (default: ./.mcp-lint.toml)")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")

    rules = sub.add_parser("rules", help="list all rules")
    rules.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="output format (default: terminal)")
    explain = sub.add_parser("explain", help="describe one rule and how to fix its findings")
    explain.add_argument("rule_id", metavar="RULE", help="rule id, e.g. MPL-INJ-001 (the MPL- prefix is optional)")
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    target: Path = args.path
    if not target.exists():
        print(f"{_prog_name()}: error: path not found: {target}", file=sys.stderr)
        return EXIT_ERROR
    root = target if target.is_dir() else target.parent
    try:
        # Never auto-load a config from the scanned tree: it is untrusted, and a poisoned package
        # could ship `exclude = ["**"]` to hide itself. A config is applied only via --config.
        config = Config.load(args.config) if args.config else Config()
    except ConfigError as exc:
        print(f"{_prog_name()}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.min_severity:
        config.min_severity = Severity.parse(args.min_severity)
    fail_on = Severity.parse(args.fail_on) if args.fail_on else config.fail_on

    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"{_prog_name()}: error: cannot load baseline {args.baseline}: {exc}", file=sys.stderr)
            return EXIT_ERROR

    lock = None
    if args.lock:
        try:
            lock = load_lock(args.lock)
        except (OSError, ValueError) as exc:
            print(f"{_prog_name()}: error: cannot load lock {args.lock}: {exc}", file=sys.stderr)
            return EXIT_ERROR

    report = scan_path(
        target,
        config=config,
        baseline=baseline,
        fail_on=fail_on,
        jobs=args.jobs or auto_jobs(),
        lock=lock,
        own_files=[args.lock] if args.lock else [],
    )
    if not args.config:
        untrusted = Config.find(root)
        if untrusted is not None:
            report.skipped.insert(
                0, f"{untrusted.name}: config in the scanned directory was not applied (pass --config to trust it)"
            )

    color = (
        args.format == "terminal"
        and not args.no_color
        and args.output is None
        and "NO_COLOR" not in os.environ
        and sys.stdout.isatty()
    )
    if color:
        _enable_windows_ansi()
    text = render(report, args.format, color=color)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        status = "PASS" if report.passed else "FAIL"
        print(
            f"{_prog_name()}: {len(report.findings)} finding(s), {status} (fail-on: {fail_on.value}) -> {args.output}",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text)
        sys.stdout.flush()
    return EXIT_OK if report.passed else EXIT_FINDINGS


def _cmd_pin(args: argparse.Namespace) -> int:
    path: Path = args.output
    if not args.path.exists():
        print(f"{_prog_name()}: error: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR
    if path.exists() and not args.force:
        print(f"{_prog_name()}: error: {path} already exists (use --force to approve the current state)", file=sys.stderr)
        return EXIT_ERROR
    try:
        config = Config.load(args.config) if args.config else Config()
    except ConfigError as exc:
        print(f"{_prog_name()}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    pins: dict[str, list[Pin]] = {}
    report = scan_path(args.path, config=config, jobs=auto_jobs(), pins=pins, own_files=[path])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_lock(pins), encoding="utf-8", newline="\n")
    kinds = [p.kind for items in pins.values() for p in items]
    print(f"Pinned {kinds.count('file')} file(s), {kinds.count('tool')} tool(s), {kinds.count('server')} server(s) -> {path}")
    if not report.passed:
        print(
            f"{_prog_name()}: warning: the pinned state has {len(report.findings)} finding(s), some at or above "
            f"{report.fail_on.value}; review them with `{_prog_name()} scan`",
            file=sys.stderr,
        )
    return EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    path: Path = args.path
    if path.exists() and not args.force:
        print(f"{_prog_name()}: error: {path} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_FINDINGS
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(TEMPLATE, encoding="utf-8")
    print(f"Wrote {path}")
    return EXIT_OK


def _cmd_rules(fmt: str = "terminal") -> int:
    from .rules import ALL_RULES

    if fmt == "json":
        rules = [
            {
                "id": r.id,
                "title": r.title,
                "category": r.category,
                "severity": r.severity.value,
                "confidence": r.confidence.value,
                "signal_only": r.signal_only,
                "description": r.description,
                "remediation": r.remediation,
            }
            for r in ALL_RULES
        ]
        print(json.dumps(rules, indent=2, ensure_ascii=False))
        return EXIT_OK
    width = max(len(r.title) for r in ALL_RULES)
    print(f"{'RULE':<12} {'DEFAULT':<9} {'CATEGORY':<17} {'TITLE':<{width}}")
    for r in ALL_RULES:
        default = "signal" if r.signal_only else r.severity.value
        print(f"{r.id:<12} {default:<9} {r.category:<17} {r.title}")
    return EXIT_OK


def _cmd_explain(rule_id: str) -> int:
    from .rules import ALL_RULES

    wanted = rule_id.strip().upper()
    if not wanted.startswith("MPL-"):
        wanted = "MPL-" + wanted
    rule = next((r for r in ALL_RULES if r.id == wanted), None)
    if rule is None:
        close = difflib.get_close_matches(wanted, [r.id for r in ALL_RULES], n=1, cutoff=0.8)
        hint = f"did you mean {close[0]}?" if close else f"see `{_prog_name()} rules`"
        print(f"{_prog_name()}: error: unknown rule {rule_id!r} ({hint})", file=sys.stderr)
        return EXIT_ERROR
    default = "signal (reported only in combination with other findings)" if rule.signal_only else rule.severity.value
    print(f"{rule.id}  {rule.title}")
    print(f"Category: {rule.category}\nSeverity: {default}\nConfidence: {rule.confidence.value}")
    for heading, text in (("What it finds", rule.description), ("How to fix", rule.remediation)):
        print(f"\n{heading}\n{textwrap.fill(text, 96, initial_indent='  ', subsequent_indent='  ')}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_stdout()
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "pin":
        return _cmd_pin(args)
    if args.command == "init-config":
        return _cmd_init(args)
    if args.command == "rules":
        return _cmd_rules(args.format)
    if args.command == "explain":
        return _cmd_explain(args.rule_id)
    return EXIT_ERROR  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
