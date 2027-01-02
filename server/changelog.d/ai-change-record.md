### Added: a record of what AI applications change at once

- Each change to a finding that a connected AI application makes without a
  confirmation is now recorded with the values before and after, the person, the
  connection and the reason. When the record cannot be written, the finding does
  not change.
- The console does not show these records yet.
- A migration adds the table `mcp_ai_changes`.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-authorization.md
