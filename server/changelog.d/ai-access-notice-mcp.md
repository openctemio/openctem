### Changed: people who used AI only over MCP count when AI has to be given again

- **Read before upgrading:** outside AI applications and API keys on `/api/v1/mcp` stop working until an owner or administrator adds their person at Settings, AI, "Who can use AI". Connections stay and work again then.
- Owners and administrators of an organization where people used AI only over MCP in the last 30 days now get the notice "Choose who can use AI" too, once. Who has the notice already gets no second one, and nobody gets it where somebody can use AI by now.
- "Choose from these people" offers those people as well. A key counts only when the audit log has a call of it over MCP.
- Migration: 20261228231500 adds the notices and changes no other row. The API may keep running.
- Docs: server/docs/specs/ai-access-list.md
