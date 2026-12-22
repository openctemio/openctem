### Added: choose the finding status at which Jira issues are created automatically

- **When to create issues** on a Jira connection has a new choice, **Create the issue**: as soon as found (New, the default and today's behaviour), after triage (Confirmed), or when a fix is under way (In progress). Severity, priority class, KEV and the daily limit still apply as before.
- A finding that passes but has not reached the chosen status is held as "waiting for status" (its own count on the policy, and "Not sent to Jira yet. Sent when the finding is Confirmed" on the finding), and its issue is created right after a person moves it to that status, through the same lock and daily limit, so it is created once. The 2-minute release job covers status changes made elsewhere.
- A person can still create the issue by hand at any status. The policy change audit record includes the new field.
- API: `create_from_status` on `GET`/`PUT /api/v1/integrations/{id}/ticket-create-policy` and its preview (`new`, `confirmed`, `in_progress`; anything else is 400; empty means `new`); hold reason `waiting_status`.
- Migration `ticket_create_policy_from_status` adds a column with a default and widens the hold reason check; it rewrites no data.
- Docs: server/docs/architecture/ticket-create-policy.md, server/docs/how-to/configure-jira-ticketing.md
