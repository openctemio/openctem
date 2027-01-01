### Added: a connected AI gets the data flow of a code finding

- `get_finding` with `include: ["evidence"]` also gives `evidence.flow`: the steps the scanner followed and the code at them, when a data flow of the finding's commit is stored. `code_access` says whether every step has its code.
- Secrets, hidden characters and personal data are removed as before. The organization's switch, the consent and the person's rights apply unchanged; the consent page names the code on the way of the data.
- Docs: server/docs/specs/mcp-finding-details.md
