### Fixed: a canceled campaign epic no longer marks the campaign's tasks fixed

- Moving a campaign's Jira epic to a done status marks its tasks fixed only when the epic was closed as fixed: its resolution says so (Done, Fixed, ...), or, with no resolution, its status name does. An epic closed as Won't Do, Canceled, Declined or Duplicate, or a bare "Closed" with no resolution, marks nothing fixed. OpenCTEM posts a note on the epic saying so.
- Every campaign epic reaching a done status is recorded in the audit log ("Campaign epic marked done", with the issue, status, resolution, Jira account and whether a fix was claimed).
- A done-category status with another name that means fixed (for example "Fixed") now counts too.
- Docs: server/docs/architecture/ticketing-integration.md (inbound, campaign epic), server/docs/architecture/remediation-campaign-jira-sync.md (inbound status sync)
