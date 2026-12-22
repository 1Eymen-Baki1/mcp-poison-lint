# Security policy

## Supported versions

Only the latest release on [PyPI](https://pypi.org/project/mcp-poison-lint/) receives security fixes.

## Report a vulnerability

Report it privately: open the repository's **Security** tab and choose **Report a vulnerability**. If that
button is missing, open an issue that asks for a private contact and leave the details out.

Please include the version (`mcp-lint --version`), the smallest input that shows the problem and what happens.

## What counts

`mcp-lint` reads hostile files, so these are vulnerabilities:

- a scanned file that makes the scanner execute code, open a network connection or read files outside the target
- a scanned file that hides its own findings, for example by changing the configuration or the report output
- a small file that hangs the scan or exhausts memory

These are not; use the issue templates instead:

- **An attack that no rule detects.** Propose a new rule.
- **A finding on harmless text.** Report a false positive.

Never put real secrets or live malicious URLs in a report. Use placeholders and `.invalid` host names.
