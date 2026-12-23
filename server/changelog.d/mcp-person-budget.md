### Changed: one hourly request budget per person for AI assistants

- The 3,600 requests an hour of the MCP endpoint now also count per person, over all their connected applications and every API replica. Each connection keeps its own budget too. A person whose applications together send more gets 429 with Retry-After.
- Docs: server/docs/architecture/mcp-authorization.md
