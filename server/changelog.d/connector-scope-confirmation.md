### Behaviour change: a Tenable.sc connector set up without access to all assets waits before it adds to the scope

- When a member who sees only part of the assets creates a Tenable.sc connector, or changes its address, credentials or filters, the names and addresses it syncs are no longer added to the scope at once. Somebody with access to all assets confirms the connector once, on its card. Syncs, assets and findings go on as before, and what was synced meanwhile is added after the confirmation.
- Connectors that exist at the upgrade go on as before, and entries already in the scope stay.
- A sync no longer writes the connector's settings back when it ends, so a change made while it runs stays. Two people who change a connector at the same time: the second gets 409 `CONNECTOR_CHANGED` instead of undoing the first.
- **Upgrade note:** before going back to an earlier version, switch off the connectors that wait for this confirmation. Earlier versions do not know that they wait.
- **Migration:** adds one empty column to `integrations`. No row is rewritten.
- API: an integration has `scope_held_at`, `scope_can_confirm` and `scope_confirmers`; `POST /integrations/{id}/scope/approve` ends the wait.
- Docs: server/docs/architecture/tenable-sc-connector.md
