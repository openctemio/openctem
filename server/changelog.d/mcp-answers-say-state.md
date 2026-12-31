### Changed: connected AI applications are told what happened

- Every answer of an MCP tool that changes something starts with `state` and a
  sentence the assistant can repeat; anything not carried out starts with
  "NOT DONE", and a change made only in part is `partly_done` and starts with
  "DONE ONLY IN PART". The fields that were there before are unchanged.
- A confirmation that cannot be used says which reason it is and what to do
  next; `get_status` adds `state`, `say` and the link. The error codes
  `waiting`, `refused`, `expired` and `different_arguments` take the
  place of most `not_confirmed` answers.
- A change cut off midway (time out, fault) answers `outcome_unknown`, not
  retryable: read the current state first. A read cut off says nothing was
  changed.
- A tool name that does not exist is answered as a tool result (`unknown_tool`)
  that names the nearest tool the person can use, not as a protocol error.
- With no filter, `finding_stats` counts for a connected person what
  `list_findings` lists: informational findings and compliance checks are not
  in `open`; `left_out` and `say` give their number.
- An answer that was cut, moved or past the end says so in `say`: a `limit` over
  the most, a page after the last one, a `since` older than 90 days in
  `my_work`, and the systems of `get_threat` that are not listed.
- Docs: server/docs/architecture/mcp-server.md, server/docs/architecture/mcp-authorization.md
