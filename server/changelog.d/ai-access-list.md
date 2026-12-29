### Added: the list of who can use AI

- **Read before upgrading:** after the upgrade nobody can use AI until an owner or administrator chooses who, owners and administrators included. **Outside AI applications connected over MCP, and API keys used there, stop too** until their person is chosen. The upgrade says how many people used AI in the last 30 days, and the owners and administrators of those organizations get one notice. They choose at Settings, AI, "Who can use AI" (`/settings/ai/access`), where the people who used AI lately are proposed.
- People and groups get one of two roles: "Use AI" (ask, large work, chat, an own AI application) or "Take work by itself" (also: the AI takes what is assigned to them). A group from the company directory works too. Up to 1,000 at once.
- The role gives no right on a finding: what a person may not open, their AI may not open either. `ai_triage:trigger` alone no longer lets anybody use AI.
- Work that waited before the upgrade is kept and goes on once its person can use AI. Automations count by their owner. Automatic triage counts by whoever turned it on; turning it on or widening it needs AI, and somebody who can use AI takes it over by saving it.
- The assistant answers only people on the list: to others the button does not show, and a question gets 403 `AI_ACCESS_REQUIRED`.
- AI applications and API keys on `/api/v1/mcp` count by the person they belong to. Connections stay. Without the role the answer is 403 `AI_ACCESS_REQUIRED`.
- Whoever may manage groups but not the AI settings cannot give AI by adding somebody to such a group.
- New: `GET` and `PATCH /organization/settings/ai/access`, `GET .../access/candidates` and `.../access/recent-users`, `GET /me/ai-access`.
- Migrations: one empty column on the roles and one notice for each owner and administrator concerned, also where people used AI only over MCP. The API may keep running.
- Docs: server/docs/specs/ai-access-list.md, server/docs/architecture/authorization-matrix.md, server/docs/architecture/ai-triage.md, server/docs/architecture/ai-assistant.md, server/docs/specs/in-product-assistant.md
