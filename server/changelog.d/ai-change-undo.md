### Added: undo of what AI applications change at once

- A person can take back, within 30 days, changes a connected AI application
  made at once for them, through `POST /api/v1/ai-work/runs/{id}/undo` or by
  asking the application (tool `undo_change`, only for its own changes). This
  also works while AI is turned off.
- A finding somebody has changed since stays as it is, and the answer says who
  and when. Rights are checked again for each finding.
- An assignment can be taken back too: the former assignee returns if they may
  still be assigned, and a team is taken off only if that change added it.
- `update_findings`, `report_fix` and a `propose_finding_status` decision applied
  at once now answer with a `change_id` for each finding changed and the
  `run_id`.
- A migration adds two columns to `mcp_ai_changes`.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-authorization.md, server/docs/architecture/mcp-server.md
