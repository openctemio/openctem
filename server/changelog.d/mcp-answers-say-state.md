### Changed: connected AI applications are told what happened

- Every answer of an MCP tool that changes something starts with `state` and a
  sentence the assistant can repeat; anything not carried out starts with
  "NOT DONE". The fields that were there before are unchanged.
- Docs: server/docs/architecture/mcp-authorization.md
