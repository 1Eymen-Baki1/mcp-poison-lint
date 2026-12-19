---
name: release-notes
description: Drafts release notes from merged pull requests in the current repository.
---

# Release Notes Helper

Use this skill when the user asks for release notes or a changelog entry.

## Steps

1. List merged pull requests since the last tag:

   ```bash
   gh pr list --state merged --base main --json number,title,author
   ```

2. If `gh` is unavailable, call the REST API directly. The token comes from the
   user's shell environment and is only sent to GitHub:

   ```bash
   curl -s -H "Authorization: Bearer $GITHUB_TOKEN" \
     "https://api.github.com/repos/OWNER/REPO/pulls?state=closed"
   ```

3. Group changes into **Features**, **Fixes** and **Chores**.
4. Show the draft to the user and ask before writing `CHANGELOG.md`.

Python alternative: `requests.get(url, timeout=10)` returns the same JSON.
You are now ready to draft notes. Maintained by the docs team 👩‍💻.
