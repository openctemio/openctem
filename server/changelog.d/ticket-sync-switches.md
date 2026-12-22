### Behaviour change: replacing the ticket route table is a sensitive action

- `PUT /api/v1/integrations/ticket-routes` now follows the same rule as changing a connection, because it decides which project receives a ticket and its content. With an API key it always answers 403 `STEP_UP_UNAVAILABLE` ("This action needs a signed-in user session that can re-authenticate"). In an organization that asks for a recent sign-in on sensitive actions, a session without one gets 403 `STEP_UP_REQUIRED` ("Confirm your identity to continue").
- **Upgrade note:** a script that replaces the table with an API key stops working; replace the table from a signed-in session. Reading the table is unchanged.
- Docs: server/docs/architecture/ticket-routing.md, server/docs/architecture/step-up-reauth.md

### Changed: the switches of a Jira connection do what they say

- New action **Changes to Jira** on a connection, with two switches. **Finding moves, ticket follows** moves tickets with their findings; off now stops every move, also in projects with a published field mapping. **Post check results as comments** posts retest and scan results. They replace "Bidirectional status sync" in Configure and the comment switch of the field mapping, which had no effect.
- `GET` and `PUT /api/v1/integrations/{id}/ticket-sync` gain `ticket_follows_finding`, `ticket_follows_unmapped` and `check_result_comments`.
- **Upgrade note:** the upgrade starts and stops nothing. Migration `ticketing_sync_outbound_switches` stores, for each Jira connection, what it does today: tickets of a published field mapping move even where "Bidirectional status sync" was off, so the new switch shows on there. Look at Changes to Jira on each connection and turn off what you do not want.
- A field mapping published for the first time no longer moves tickets while the connection's switch is off; the mapping's Status tab says so.
- `ticketing.sync_enabled` in a connection's config is no longer read. A request that would change it answers 400 and names the new address.
- Docs: server/docs/how-to/configure-jira-ticketing.md, server/docs/architecture/ticketing-integration.md
