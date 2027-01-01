### Added: put back SLA deadlines a platform fault had moved

- A new server command, `sla-correct`, restores deadlines that a fault of the
  platform had moved earlier, to the date each finding's history recorded before
  the fault. The first fault it covers is the recompute that stored a version
  match without its P2 cap (fixed in v0.20.0).
- It changes nothing unless run with `-apply`, writes an undo file, and can take
  a run back. Each finding's history, the audit log and one notice to the
  organization's administrators show the change; "why this date" and the MCP
  `get_finding` tool name it.
- **Upgrade note:** nothing happens by itself. Run the dry run to see whether
  any deadline is affected.
- Docs: server/docs/architecture/priority-explainability.md
