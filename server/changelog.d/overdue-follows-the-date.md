### Behaviour change: a finding is overdue from the moment its deadline passes

- Every overdue figure, the SLA status filter, the SLA breakdown, the dashboard, the CVE list and the MCP tools now count an open finding as overdue by its deadline, without waiting for the job that runs every 15 minutes. A finding whose deadline was moved ahead stops counting at once. Findings put on hold are counted in the lists too.
- A date without a time in a deadline filter, and the days shown as left or late, are counted in the organization's time zone (UTC when none is set).
- "My findings due soon" no longer includes findings you already reported fixed.
- Upgrade note: nothing to do. No stored deadline or status changes; some overdue numbers may rise or fall slightly after the upgrade.
- Docs: server/docs/architecture/sla-escalation.md
