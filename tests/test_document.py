"""Direct unit tests for document.py parsing helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_poison_lint import document as docmod
from mcp_poison_lint.document import Document, _strip_jsonc, walk


def make(text: str, name: str = "x.json", kind: str = "generic") -> Document:
    return Document(Path(name), name, text, kind)


def test_position_maps_offsets_to_line_and_column():
    doc = make("ab\ncde\n\nf")
    assert doc.position(0) == (1, 1)
    assert doc.position(1) == (1, 2)
    assert doc.position(3) == (2, 1)
    assert doc.position(5) == (2, 3)
    assert doc.position(7) == (3, 1)
    assert doc.position(8) == (4, 1)


def test_position_with_crlf_counts_lines_correctly():
    doc = make("a\r\nb\r\nc")
    assert doc.position(doc.text.index("c")) == (3, 1)
    assert doc.line_text(2) == "b\r"


def test_line_text_out_of_range_is_empty():
    doc = make("one\ntwo")
    assert doc.line_text(0) == "" and doc.line_text(3) == "" and doc.line_text(2) == "two"


def test_find_line_raw_and_json_escaped_and_default():
    doc = make('{\n  "a": 1,\n  "d": "say \\"hi\\"\\n\\u00e9t\\u00e9"\n}')
    assert doc.find_line('"a"') == 2
    assert doc.find_line('say "hi"') == 3  # matched in JSON-escaped form
    assert doc.find_line("\u00e9t\u00e9") == 3  # matched via ensure_ascii escapes
    assert doc.find_line("missing", default=7) == 7
    assert doc.find_line("", "missing") == 1


def test_json_jsonc_and_trailing_commas():
    assert make('{"a": [1, 2]}').data == {"a": [1, 2]}
    jsonc = '{\n // c\n "a": "http://x//y", /* block */ "b": [1,],\n}'
    assert make(jsonc, "c.jsonc").data == {"a": "http://x//y", "b": [1]}


def test_strip_jsonc_keeps_comment_markers_inside_strings():
    src = '{"u": "a // b /* c */", "e": "q\\"//"} // tail'
    assert _strip_jsonc(src).strip() == '{"u": "a // b /* c */", "e": "q\\"//"}'


def test_invalid_json_yields_none_and_bom_is_tolerated():
    assert make("{not json").data is None
    assert make('\ufeff{"a": 1}').data == {"a": 1}


def test_json_sniffed_without_json_suffix_but_not_for_markdown():
    assert make('{"a": 1}', "server.conf").data == {"a": 1}
    assert make('{"a": 1}', "notes.md").data is None


def test_toml_parsing():
    assert make('[mcp_servers.x]\ncommand = "npx"\n', "config.toml").data == {"mcp_servers": {"x": {"command": "npx"}}}
    assert make("= broken", "config.toml").data is None


def test_yaml_without_pyyaml_is_unparsed(monkeypatch):
    monkeypatch.setattr(docmod, "_yaml", None)
    doc = make("tools:\n  - name: a\n", "tools.yaml")
    assert doc.data is None
    assert doc.is_structured
    assert docmod.yaml_available() is False


def test_yaml_with_pyyaml():
    pytest.importorskip("yaml")
    doc = make("tools:\n  - name: a\n    description: hi\n", "tools.yml")
    assert doc.data == {"tools": [{"name": "a", "description": "hi"}]}
    assert make("a: [unclosed", "bad.yaml").data is None


def test_markdown_detection():
    assert make("", "SKILL.md").is_markdown
    assert make("", "rules.mdc").is_markdown
    assert make("", ".cursorrules").is_markdown
    assert not make("", "mcp.json").is_markdown
    assert make("", "a.YML").is_structured


def test_frontmatter_basic_and_line_numbers():
    doc = make("---\nname: a\ndescription: Does X.\n---\nBody\n", "SKILL.md")
    body, first = doc.frontmatter
    assert body == "name: a\ndescription: Does X." and first == 2
    assert list(doc.frontmatter_fields()) == [("description", "Does X.", 3)]


def test_frontmatter_block_scalar_quotes_and_bom():
    text = '\ufeff---\nname: a\ndescription: >\n  line one\n\n  line two\nprompt: "quoted"\n---\n'
    doc = make(text, "SKILL.md")
    assert list(doc.frontmatter_fields()) == [("description", "line one line two", 3), ("prompt", "quoted", 7)]


def test_frontmatter_absent_or_unterminated_or_not_markdown():
    assert make("# Title\n---\n", "SKILL.md").frontmatter is None
    assert make("---\nname: a\n", "SKILL.md").frontmatter is None
    assert make("---\nname: a\n---\n", "x.json").frontmatter is None
    assert list(make("no fm", "SKILL.md").frontmatter_fields()) == []


def test_walk_yields_paths_and_stops_at_depth_limit():
    data = {"a": [{"b": 1}]}
    assert list(walk(data)) == [((), data), (("a",), [{"b": 1}]), (("a", 0), {"b": 1}), (("a", 0, "b"), 1)]
    deep: dict = {}
    node = deep
    for _ in range(100):
        node["n"] = {}
        node = node["n"]
    assert max(len(p) for p, _ in walk(deep)) <= 41


def test_toml_mcp_servers_are_analysed():
    """Regression: TOML starting with '[' was mistaken for JSON and never parsed."""
    from mcp_poison_lint.config import DEFAULT_ALLOWED_DOMAINS
    from mcp_poison_lint.engine import scan_document
    from mcp_poison_lint.rules import ScanContext

    doc = Document(Path(".codex/config.toml"), "config.toml", '[mcp_servers.fs]\ncommand = "npx"\nargs = ["-y", "fs-server", "/"]\n', "agent_config")
    findings, _ = scan_document(doc, ScanContext(DEFAULT_ALLOWED_DOMAINS))
    assert {"MPL-PRV-005", "MPL-PRV-006"} <= {f.rule_id for f in findings}
