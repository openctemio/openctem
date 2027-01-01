### Added: AI applications can change a severity

- A connected AI application can change the severity of a finding for its person,
  or restore the one the scanners report (tool `request_severity`, found with
  `find_tools`). It follows the rules of the findings page: a raise applies, and
  lowering waits for a second person unless this person may decide it alone. The
  answer says when nothing has changed yet.
- Such a change can be taken back within 30 days. The finding returns to exactly
  what stood before, with or without a person's override. Where that lowers the
  severity, the approval policy decides again, and the undo waits for the second
  person.
- Taking back many changes at once sends each approver one notice, not one for
  each finding. The findings list has a new filter, "Severity change pending"
  (`pending_severity_change=true`), and the notice opens it.
- Migrations add four empty columns to `mcp_ai_changes` and one to
  `finding_severity_requests`.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/finding-severity-override.md, server/docs/architecture/mcp-server.md
