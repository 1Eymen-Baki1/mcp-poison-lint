# Contributing

Bug reports, false positives and new rules are welcome. For a new rule, open a "new rule" issue first so
the idea can be discussed before you write code.

## Set up

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev,yaml]"
pytest
```

## Add a rule

1. Pick the module in `src/mcp_poison_lint/rules/` that fits: `injection.py`, `encoding.py`, `exfil.py`,
   `privileges.py`, `agent_settings.py` or `typosquat.py`.
2. Add a `RegexRule` (patterns, with an optional filter) or a `FuncRule` (a function that yields hits), give
   it the next free id and append it to `RULES` at the end of the module.
3. Write `description` (what it finds) and `remediation` (how to fix it). Users read both in
   `mcp-lint explain`.
4. Add tests to `tests/test_rules.py`: text that must be flagged, and similar harmless text that must not.
5. Run `python scripts/update_readme.py` to refresh the rules table in the README.

## Ground rules

- **No network, no execution, no new runtime dependencies.**
- **Input is hostile.** Bound every regex repeat (`{0,200}`, not `*`) where the text around it can repeat
  too, and use `[ \t]*` instead of `\s*` after `^`. `tests/test_edge_cases.py` checks how each rule scales.
- **Few false positives.** `tests/fixtures/clean_skill/` must stay at zero findings. If a match is only
  suspicious next to something else, make it a signal (`signal_only=True`) and let correlation decide.
- **Samples stay inert.** Use `.invalid` hosts and fake secrets, never live ones.

Found a security problem in the scanner itself? See [SECURITY.md](SECURITY.md).
