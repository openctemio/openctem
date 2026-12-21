### Behaviour change: a tracker connection with issue links can no longer be deleted; "Disconnect and keep history" stops it instead

- `DELETE /api/v1/integrations/{id}` now answers 409 `INTEGRATION_HAS_TICKET_LINKS` (with `details.ticket_links`) while the integration owns issue links in any state. Before, the delete removed every link with it: issue keys, URLs, last status and the tracker assignee. An integration without links is deleted as before.
- New `POST /api/v1/integrations/{id}/disconnect` (integrations:manage, recent sign-in, ticketing integrations only): turns the connection off for good, removes its stored token and inbound webhook secret, and keeps every issue link read-only. Audited as `integration.disconnected`.
- Settings > Integrations > Ticketing: "Disconnect and keep history" in a Jira connection's menu; a refused delete opens it. The row says when it was disconnected.
- No migration. No data changes on upgrade.
- Docs: server/docs/architecture/ticketing-integration.md
