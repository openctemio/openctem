### Changed: the ticketing list says whether a connection works

- A Jira connection shows **Working**, **Needs attention**, **Not working** or **Disconnected** with the cause, instead of the result of its last test. A login that Jira refuses while OpenCTEM reads changes shows as Not working at once; before, the row kept saying Connected.
- A connection whose login was not proven for 24 hours shows **Not checked lately**. A good test, a created ticket or an answer to reading changes counts as a proof.
- New `GET /api/v1/integrations/ticketing-status` and `GET /api/v1/integrations/{id}/ticketing-status` (`integrations:read`). The number of waiting findings and the key and link of the last ticket are only given to people with `integrations:manage`.
- **Upgrade note:** migration `ticket_links_connection_created_index` builds one index on `ticket_links` without blocking writes.
- Docs: server/docs/architecture/ticketing-integration.md
