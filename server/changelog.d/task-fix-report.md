### Behaviour change: the assignee of a remediation task can report it fixed

- "Mark as fixed" on a task now works for its assignee or a member of its team with `findings:fix_apply`; it no longer
  needs the right to change tasks. The MCP tool `report_fix` follows the same rule.
- A report never confirms a finding: findings that are still New stay New, and the answer says how many wait and who
  can confirm them.
- Whoever gives the work and may confirm findings gets "Confirm them too" when assigning (not ticked by default).
- An exception on a task can be requested with the right to request, as for one finding.
- Docs: server/docs/architecture/remediation-tasks.md

### Fixed: remediation actions say why they are not possible

- Buttons a person cannot use are not offered, refused findings are grouped with their reason, and an exception
  preview that covers nothing explains why.
- Docs: server/docs/architecture/remediation-tasks.md
