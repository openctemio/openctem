### Fixed: the connect page says when AI applications are turned off

- A member who opened Settings, Outside AI apps (MCP) saw all steps to connect an application and no word that they would fail
  while an owner had turned MCP off. The page now says so before the steps, and who can turn it on. New read
  `GET /api/v1/mcp-access/status` for every member: on or off, nothing else of the policy.
- When one skill is downloaded, only the pressed button shows that it is busy.
- Docs: server/docs/architecture/mcp-authorization.md
