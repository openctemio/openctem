### Added: "Start response" on a threat alert makes a campaign with one task per owner

- A threat alert's main action is now "Start response": a preview lists the tasks it will make (owner team or person, finding count, deadline), a "No owner" task for findings with no owner, the findings already in another task (left there), and an editable due date.
- Two or more owners, or a P0 finding, make an active remediation campaign `<CVE> response` holding one task per owner; one owner makes a single task with no campaign. The due date caps every task's deadline.
- An alert has one response: a second start shows the existing campaign or task. Starts are audited (`emerging_threat.response_started`).
- Later matches of the alert join their owner's task (or a new task in the campaign) while the alert is open, when the person who started it sees every asset of the organization.
- New routes `GET` and `POST /api/v1/emerging-threats/{id}/response` (`findings:vulnerabilities:read` and `findings:remediation:write`). New table `threat_alert_responses` (additive migration; no data changes, the API need not stop).
- Docs: server/docs/architecture/emerging-threat-alerts.md
