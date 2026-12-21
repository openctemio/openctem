### Added: Jira comments and status changes are copied into the finding timeline

- When a published mapping profile has "Import Jira comments to the timeline" on, each comment and comment edit on a linked Jira issue is copied into the timeline of the issue's findings, masked (secrets and e-mail addresses, author names too) and shown as a read-only card marked "From Jira". Comments restricted to a role or group in Jira, and internal service-desk notes, are never copied. Later edits of a comment share one "edited" card showing the latest text. The setting was stored before but did nothing.
- Every status change of a linked Jira issue is recorded on its findings' timelines (from, to, the Jira user), whatever the setting. It changes nothing on the finding.
- Each entry is recorded once per finding, keyed by Jira's own id, so redelivered webhooks add nothing. Only findings linked to the issue on the delivering connection receive it.
- Subscribe the Jira webhook to Comment created and Comment updated as well as Issue updated.
- Migrations `20261220201717_tracker_history_imports` (new table; the timeline entry type check is re-added NOT VALID) and `20261220201718_tracker_history_imports_validate`. No data changes, no downtime.
- Docs: server/docs/architecture/ticketing-integration.md
