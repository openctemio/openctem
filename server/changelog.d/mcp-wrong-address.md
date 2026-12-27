### Changed: an AI application with the wrong MCP address is told the right one

- `POST /mcp` answers 404 and names the path of the MCP server, `/api/v1/mcp`. Before, it answered
  403 "Missing or invalid CSRF token", which said nothing about the address. The CSRF check of
  every other request is unchanged.
- Docs: server/docs/architecture/mcp-authorization.md
