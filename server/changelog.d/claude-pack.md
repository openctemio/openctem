### Changed: contributor guidance for Claude Code is packaged in the repository

- `.claude/rules/` holds the maintainers' standing engineering, workflow and UI rules; `CLAUDE.md` points to them.
- New skills in `.claude/skills/`: `ui-screenshot-review`, `fix-defect-class`, `merge-queue` and `release`; `migration`, `pr-checklist` and `web-change` reference them.
- `.claude/settings.json` allows the read-only commands used daily and denies reading `.env` files.
- No change to the product, its API or its configuration.
Docs: none (maintainer guidance files for coding agents; nothing a user configures)
