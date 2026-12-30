### Changed: connected AI applications are told what happened

- Every answer of an MCP tool that changes something starts with `state` and a
  sentence the assistant can repeat; anything not carried out starts with
  "NOT DONE". The fields that were there before are unchanged.
- A confirmation that cannot be used says which reason it is and what to do
  next; `get_status` adds `state`, `say` and the link. The error codes
  `waiting`, `refused`, `expired`, `used` and `different_arguments` take the
  place of most `not_confirmed` answers.
- A change cut off midway (time out, fault) answers `outcome_unknown`, not
  retryable: read the current state first. A read cut off says nothing was
  changed.
- Docs: server/docs/architecture/mcp-server.md, server/docs/architecture/mcp-authorization.md
