"""Edge cases: link loops, size limits, baseline/config precedence, the `rules` command."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from conftest import POISONED, write
from mcp_poison_lint import cli
from mcp_poison_lint.discovery import discover
from mcp_poison_lint.rules import ALL_RULES

BAD_SKILL = (POISONED / "SKILL.md").read_text(encoding="utf-8")


def _link_dir(link: Path, target: Path) -> str:
    """Create a directory symlink, or a junction on Windows without symlink privilege."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return "symlink"
    except (OSError, NotImplementedError):
        pass
    if os.name == "nt":
        try:
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
            return "junction"
        except (OSError, ImportError, AttributeError):
            pass
    pytest.skip("cannot create directory links on this system")


def _link_file(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create file symlinks on this system")


# --------------------------------------------------------------------------- links
def test_directory_link_loop_terminates_and_is_reported(scan_json, tmp_path):
    write(tmp_path / "skills" / "a" / "SKILL.md", BAD_SKILL)
    _link_dir(tmp_path / "skills" / "a" / "loop", tmp_path)  # points back at the root
    code, report = scan_json(tmp_path)
    assert report["files"] == ["skills/a/SKILL.md"]  # scanned exactly once
    assert any(s.startswith("skills/a/loop/") and "not followed" in s for s in report["skipped"])
    assert code == 1


def test_link_to_outside_tree_is_not_followed(scan_json, tmp_path):
    outside = tmp_path / "outside"
    write(outside / "SKILL.md", BAD_SKILL)
    root = tmp_path / "repo"
    root.mkdir()
    _link_dir(root / "vendor_skills", outside)
    code, report = scan_json(root)
    assert report["files"] == [] and code == 0
    assert report["summary"]["skipped"] == 1


def test_file_symlink_is_skipped_and_reported(scan_json, tmp_path):
    real = write(tmp_path / "elsewhere.txt", BAD_SKILL)
    root = tmp_path / "repo"
    root.mkdir()
    _link_file(root / "SKILL.md", real)
    _, report = scan_json(root)
    assert report["files"] == []
    assert report["skipped"] == ["SKILL.md: symlink not followed"]


def test_discover_has_no_duplicates_with_many_links(tmp_path):
    write(tmp_path / "prompts" / "p.md", "hello")
    for i in range(3):
        _link_dir(tmp_path / f"l{i}", tmp_path)
    skipped: list[str] = []
    found = [f.relpath for f in discover(tmp_path, on_skip=lambda rel, why: skipped.append(rel))]
    assert found == ["prompts/p.md"]
    assert sorted(skipped) == ["l0/", "l1/", "l2/"]


# --------------------------------------------------------------------------- size limit
def test_large_file_is_skipped_in_directory_scan(scan_json, tmp_path):
    write(tmp_path / "SKILL.md", BAD_SKILL + "\n" + "padding " * 400)
    write(tmp_path / ".mcp-lint.toml", "max_file_size = 1000\n")
    write(tmp_path / "unrelated.bin", "x" * 5000)  # not an agent artifact: not reported
    code, report = scan_json(tmp_path)
    assert code == 0 and report["files"] == []
    assert len(report["skipped"]) == 1
    assert report["skipped"][0].startswith("SKILL.md: larger than max_file_size (")


def test_file_at_exact_limit_is_scanned(scan_json, tmp_path):
    path = write(tmp_path / "SKILL.md", BAD_SKILL)
    size = path.stat().st_size
    write(tmp_path / ".mcp-lint.toml", f"max_file_size = {size}\n")
    _, report = scan_json(tmp_path)
    assert report["files"] == ["SKILL.md"]
    write(tmp_path / ".mcp-lint.toml", f"max_file_size = {size - 1}\n")
    _, report = scan_json(tmp_path)
    assert report["files"] == []


def test_explicit_large_file_respects_limit(scan_json, run, tmp_path):
    path = write(tmp_path / "SKILL.md", BAD_SKILL)
    cfg = write(tmp_path / "cfg.toml", "max_file_size = 100\n")
    code, report = scan_json(path, "--config", str(cfg))
    assert code == 0 and report["files"] == []
    assert "larger than max_file_size" in report["skipped"][0]
    code, out, _ = run("scan", path, "--config", cfg, "--no-color")
    assert "skipped: SKILL.md: larger than max_file_size" in out
    code, out, _ = run("scan", path, "--config", cfg, "--format", "md")
    assert "Skipped files" in out


def test_default_limit_is_two_megabytes(tmp_path):
    big = write(tmp_path / "SKILL.md", "---\nname: a\ndescription: b\n---\n" + "a" * 2_000_001)
    skipped: list[str] = []
    assert list(discover(tmp_path, on_skip=lambda rel, why: skipped.append(why))) == []
    assert big.exists() and "2000000" in skipped[0]


def test_invalid_max_file_size(run, tmp_path):
    write(tmp_path / ".mcp-lint.toml", "max_file_size = 0\n")
    code, _, err = run("scan", tmp_path)
    assert code == 2 and "max_file_size" in err


# --------------------------------------------------------------------------- baseline + config
@pytest.fixture
def repo(tmp_path):
    work = tmp_path / "repo"
    shutil.copytree(POISONED, work)
    return work


def _ids(report: dict) -> set[str]:
    return {f["rule_id"] for f in report["findings"]}


def test_config_filters_before_baseline(run, scan_json, repo, tmp_path):
    baseline = tmp_path / "baseline.json"
    run("scan", repo, "--format", "json", "-o", baseline)  # baseline recorded WITHOUT config
    total = len(json.loads(baseline.read_text(encoding="utf-8"))["findings"])

    write(repo / ".mcp-lint.toml", 'disable = ["MPL-ENC-*"]\n')
    code, report = scan_json(repo, "--baseline", str(baseline))
    summary = report["summary"]
    assert code == 0 and report["findings"] == []
    # ignored findings are counted as suppressed, never as baselined
    assert summary["suppressed"] > 0
    assert summary["suppressed"] + summary["baselined"] == total


def test_baseline_recorded_with_config_does_not_hide_findings_config_no_longer_ignores(run, scan_json, repo, tmp_path):
    cfg = write(tmp_path / "strict.toml", 'disable = ["MPL-INJ-001"]\n')
    baseline = tmp_path / "baseline.json"
    run("scan", repo, "--config", cfg, "--format", "json", "-o", baseline)
    code, report = scan_json(repo, "--baseline", str(baseline))  # no config now
    assert code == 1
    assert _ids(report) == {"MPL-INJ-001"}


def test_explicit_config_replaces_autodiscovered_config(scan_json, repo, tmp_path):
    write(repo / ".mcp-lint.toml", 'disable = ["MPL-INJ-*", "MPL-ENC-*"]\nfail_on = "critical"\n')
    _, auto = scan_json(repo)
    assert not any(i.startswith(("MPL-INJ", "MPL-ENC")) for i in _ids(auto))
    assert auto["fail_on"] == "critical"

    other = write(tmp_path / "other.toml", 'disable = ["MPL-PRV-*"]\n')
    _, explicit = scan_json(repo, "--config", str(other))
    ids = _ids(explicit)
    assert any(i.startswith("MPL-INJ") for i in ids)  # auto config was NOT merged in
    assert not any(i.startswith("MPL-PRV") for i in ids)
    assert explicit["fail_on"] == "high"


def test_fail_on_flag_beats_config_with_baseline(run, repo, tmp_path):
    baseline = tmp_path / "baseline.json"
    run("scan", repo, "--format", "json", "-o", baseline)
    data = json.loads(baseline.read_text(encoding="utf-8"))
    # keep only critical findings in the baseline -> high/medium/low remain
    data["findings"] = [f for f in data["findings"] if f["severity"] == "critical"]
    baseline.write_text(json.dumps(data), encoding="utf-8")
    write(repo / ".mcp-lint.toml", 'fail_on = "low"\n')
    assert run("scan", repo, "--baseline", baseline)[0] == 1
    assert run("scan", repo, "--baseline", baseline, "--fail-on", "critical")[0] == 0


def test_min_severity_flag_overrides_config_and_counts_as_suppressed(scan_json, repo):
    write(repo / ".mcp-lint.toml", 'min_severity = "low"\n')
    _, report = scan_json(repo, "--min-severity", "critical")
    assert {f["severity"] for f in report["findings"]} == {"critical"}
    assert report["summary"]["suppressed"] > 0


def test_baseline_formats(scan_json, run, repo, tmp_path):
    full = tmp_path / "full.json"
    run("scan", repo, "--format", "json", "-o", full)
    fps = [f["fingerprint"] for f in json.loads(full.read_text(encoding="utf-8"))["findings"]]
    for payload in (fps, {"fingerprints": fps}, [{"fingerprint": fp} for fp in fps]):
        b = write(tmp_path / "b.json", json.dumps(payload))
        code, report = scan_json(repo, "--baseline", str(b))
        assert code == 0 and report["findings"] == []
    bad = write(tmp_path / "bad.json", json.dumps({"something": 1}))
    assert run("scan", repo, "--baseline", bad)[0] == 2
    assert run("scan", repo, "--baseline", tmp_path / "missing.json")[0] == 2


# --------------------------------------------------------------------------- rules command
def test_rules_command_output_format(capsys):
    assert cli.main(["rules"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["RULE", "DEFAULT", "CATEGORY", "TITLE"]
    rows = lines[1:]
    assert len(rows) == len(ALL_RULES)
    for row, rule in zip(rows, ALL_RULES):
        rule_id, default, category, *title = row.split()
        assert rule_id == rule.id
        assert default == ("signal" if rule.signal_only else rule.severity.value)
        assert category == rule.category
        assert " ".join(title) == rule.title


def test_rules_command_marks_signal_rules():
    signal = {r.id for r in ALL_RULES if r.signal_only}
    assert signal == {"MPL-EXF-001", "MPL-PRV-009"}


def test_rules_command_takes_no_arguments(run):
    with pytest.raises(SystemExit) as exc:
        run("rules", "extra")
    assert exc.value.code == 2
