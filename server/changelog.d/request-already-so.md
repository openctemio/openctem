### Fixed: no second request for what is already so

- Asking to mark a finding as a false positive when it already is one makes no request. The console answers with a conflict, an AI application gets `already_so`, and an automation step goes on.
- `list_finding_transitions` says when a request waits for its decision (`pending_request`), and no longer offers another request until then.
- Docs: server/docs/architecture/mcp-server.md
