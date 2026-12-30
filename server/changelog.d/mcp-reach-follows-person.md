### Changed: an AI connection reads what its person may read

- A sign-in connection (browser or device code) now reads the data its person
  may read, checked at every request. There is no separate "all organization
  data" choice. Losing the role narrows the connection at once.
- A terminal sign-in by device code can be given the details of findings when
  the organization allows them, the person ticks them and has just verified.
- Connections made before this change stay as they are until their person
  widens them on the Connected apps page (new route
  `POST /api/v1/mcp-access/my-connections/{id}/person-reach`). API keys are
  unchanged.
- The migration adds columns only; the API need not stop.
- Docs: server/docs/architecture/mcp-authorization.md, server/docs/architecture/mcp-server.md
