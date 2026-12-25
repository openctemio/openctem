### Behaviour change: a program entry over your own scope waits when the person sees only part of the assets

- When a member who sees only part of the assets imports, re-imports, accepts or reactivates a program, an entry that overlaps your organization's own scope waits for approval by someone with access to all assets. Own scope is your targets and exclusions, in effect or waiting, and your verified domains. The other entries of the program take effect as before, and the preview shows which ones wait.
- **Upgrade note:** program entries already in effect stay in effect until the program is suspended and reactivated by such a member.
- API: `needs_full_access` on each entry of a program preview.
- Docs: server/docs/architecture/bounty-programs.md
