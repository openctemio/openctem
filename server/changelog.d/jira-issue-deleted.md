### Added: a Jira issue deleted in Jira unlinks, and the finding stays open

- The `jira:issue_deleted` webhook and a daily check find a deleted issue. Its links move to `deleted` (kept as history), the URL leaves the finding's ticket list, the timeline records it and the finding's assignee (else the person who made the link) gets a notice. The finding's status never changes; the finding page offers "Create a new ticket".
- A delete event for an issue the integration can still read is ignored. The daily check reads each link at most once a day, never treats an issue in a project the integration cannot see as deleted, and changes nothing when more than half of one integration's links look deleted at once.
- Subscribe the Jira webhook to "issue deleted" as well as "issue updated" to get it at once; otherwise the daily check finds it within a day.
- Migrations `20261221100000_ticket_links_drift_checked` (a nullable column) and `20261221100100_ticket_links_drift_index` (a partial index, built concurrently). No data changes; the API need not stop.
- Docs: server/docs/architecture/ticketing-integration.md
