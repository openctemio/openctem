### Behaviour change: finding_stats says which findings each severity count covers

- `finding_stats` (connected AI applications and the built-in chat) now returns `open_by_severity`, the open findings by severity, which adds up to `open`.
- The field `by_severity` is renamed to `by_severity_all_states`: it counts every state, closed included, and adds up to `total`. A client that reads `by_severity` from this tool must switch to one of the two names. The REST API is not changed.
- Before, the only split by severity counted every state beside the open count, so an assistant could report closed findings as open.
- The tool's description says which figures count open findings and which count every state.
- Docs: server/docs/architecture/mcp-server.md
