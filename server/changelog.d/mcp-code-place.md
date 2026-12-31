### Added: a connected AI gets where the code of a finding is

- `get_finding` with `include: ["location"]` also gives the repository, commit, branch and last line of a finding in source or configuration code, where stored.
- With `include: ["evidence"]` it gives the stored lines around the finding (`evidence.around`, at most 40 lines and 6 KB) and `code_access`: how much code is in the answer, where else it can be read and, when there are no lines, why. Secrets, hidden characters and personal data are removed as before. The organization's switch, the consent and the person's rights apply unchanged.
- The text "requires login", which a scanner sends in place of code it kept back, is no longer given as code.
- The finding page says so when a scan of source code stored none of its lines.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
