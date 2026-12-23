### Added: the API shows and filters what AI agents and API keys did

- The API returns who acted through an AI agent or an API key as `via`: on a finding's timeline, comments, approval, severity
  and retest requests, scan approval requests, scan runs, remediation tasks and their history.
- Filter `via` (`any` AI agent, or one label's id) on findings, a finding's timeline, approvals, scan approvals, scan runs,
  remediation tasks and the audit log, and in the findings and audit exports.
- The findings export has a column with the AI agents that worked on each finding.
- The client of a pentest campaign does not see which AI agents the team uses.
- Upgrade: adds one index on the audit log, built without blocking writes.
- Docs: server/docs/architecture/via-label.md
