# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-26

### Added

- `MPL-INJ-009` attack split across files: one file touches secrets or asks for concealment, a file it refers to
  names a collector endpoint or overrides instructions.
- Text files that a skill or prompt refers to are scanned even outside the usual folders, for example
  `references/step2.md` when the skill folder itself is scanned. Expect more files and findings than before.
- `mcp-lint pin` records approved tools, servers, skills and prompts in a lock file, and `mcp-lint scan --lock FILE`
  reports what changed (`MPL-CHG-001`) or was added (`MPL-CHG-002`) since.
- Large scans use several processes. `--jobs N` sets how many, `--jobs 1` turns it off.

### Fixed

- `MPL-EXF-004` no longer mistakes the end of inline code (`` `dig +short example.com` ``) for command substitution.

## [0.3.0] - 2026-12-22

### Security

- **Regex denial of service.** Crafted files under the size limit could hang the scan. The worst case,
  `MPL-EXF-005`, is present in 0.2.0. All rules are now tested for super-linear growth.
- FIFOs, sockets and device nodes in the scanned tree are skipped instead of opened, which could block forever.

### Added

- `MPL-ENC-006` terminal control characters and ANSI escape sequences.
- `MPL-ENC-007` link text that shows a different domain than its target.
- `MPL-EXF-006` data exfiltration through rendered image URLs.
- `MPL-PRV-011` agent settings that run shell commands automatically (hooks, status line, key helpers).
- `MPL-PRV-012` agent settings that redirect model API traffic or weaken TLS verification.
- `MPL-PRV-013` package names that imitate well-known MCP servers.
- Override phrases in nine more languages, conversation and system-prompt theft through tool parameters, and
  new description cues (tool preference, text addressed to the model, padding).
- VS Code settings and Claude Code plugin manifests and hooks are scanned as agent settings.
- `--format github`: findings as annotations on the PR diff.
- `mcp-lint explain RULE` describes a rule and how to fix its findings.
- `mcp-lint rules --format json` for scripts and editor integrations.
- A GitHub Action (`action.yml`) and a pre-commit hook (`.pre-commit-hooks.yaml`).

### Changed

- In Markdown, "same file" correlation now means the same section and at most 80 lines apart.
- Far fewer false positives on real skills: attack phrases quoted inside warnings are low, and `<system>`
  placeholders, negated secrecy, local `rsync`/`scp` and a skill's own `~/.claude/` files are no longer flagged.

Severities and fingerprints of some findings change, so regenerate baselines after upgrading.

## [0.2.0] - 2026-12-20

First release published to PyPI. Contains security fixes; upgrade from 0.1.0.

### Breaking changes

- **`.mcp-lint.toml` / `.mcp-lint.json` is no longer loaded automatically from the scanned directory.**
  That directory is the untrusted input. Pass your config explicitly:

  ```bash
  mcp-lint scan . --config .mcp-lint.toml
  ```

  A config found in the scanned directory without `--config` is ignored and listed under skipped files
  (`config in the scanned directory was not applied (pass --config to trust it)`).

### Security

- **Config bypass.** A poisoned package could ship its own `.mcp-lint.toml` (`exclude = ["**"]`,
  `disable = ["*"]`, a wider `allowlist`, a higher `fail_on` or `max_file_size = 1`) and turn a failing
  scan into `PASS`. Fixed by the breaking change above.
- **Terminal escape injection.** MCP server names, `argv` values, URLs and file paths from the scanned
  tree were printed raw, so ANSI/OSC sequences could erase findings from the terminal (`ESC[1A`,
  `ESC[2K`) or write to the clipboard (OSC 52). Control characters in evidence, titles, notes, paths,
  skipped entries and errors are now shown as `<U+001B>` in the terminal and Markdown reports.
- **YAML alias DoS.** With PyYAML installed, a ~600-byte `tools.yaml` with nested anchors/aliases
  expanded to ~10^9 nodes and hung the scan. The structure walker now expands each object once and
  has a hard node budget.

### Added

- PyPI publishing through GitHub Releases with Trusted Publishing (OIDC); the release tag must match
  the package version.
- Issue templates for false positives and new rule proposals.

## [0.1.0] - 2026-12-19

First public release (GitHub only, not published to PyPI). Affected by the security issues fixed in 0.2.0.

### Fixed

- The program name in help and error messages now follows the invoked command
  (`mcp-lint` or `mcp-poison-lint`) on every OS, including Windows `.exe` launcher paths.

### Added

- Static scanning of MCP configs, `SKILL.md` files, agent prompts and tool definitions, offline and
  with zero runtime dependencies.
- `terminal`, `json`, `md` and `sarif` output, `--fail-on` exit codes, baselines and config files.
- Optional PyYAML extra (`mcp-poison-lint[yaml]`) for structure-aware YAML checks.

[Unreleased]: https://github.com/1Eymen-Baki1/mcp-poison-lint/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/1Eymen-Baki1/mcp-poison-lint/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/1Eymen-Baki1/mcp-poison-lint/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/1Eymen-Baki1/mcp-poison-lint/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/1Eymen-Baki1/mcp-poison-lint/releases/tag/v0.1.0
