### Added: permissions for managing AI

- Four new permissions let an organization hand on the care of AI without making somebody an administrator:
  - `ai_settings:read` (See AI settings): how AI is set up, its limits and queue, and the rules for outside AI applications. Never the key of the provider.
  - `ai_settings:limit` (Pause AI and lower its limits): pause AI in one press, turn parts of it off, lower limits, take back what was allowed. Turning on or raising stays with owners and administrators; anybody else gets 403 `AI_LOOSENING_ADMIN`, and the audit log says who tried and how often.
  - `ai_access:manage` (Choose who can use AI).
  - `ai_connections:manage` (See and end people's AI connections). From which address others last used one stays with owners and administrators.
- Owners and administrators have them at once after the upgrade, without signing in again. No custom role changes, also none that was copied from the administrator: add them on the role's page. An AI application, an AI agent, an API key and a service account never have one.
- `GET /organization/settings/ai/queue` says whether the caller can continue paused work and, if not, whom to ask.
- Docs: server/docs/specs/ai-rights.md, server/docs/architecture/authorization-matrix.md

### Changed: AI settings are not saved over somebody else's change

- Automatic triage, use cases and the assistant answer 409 when the setting changed since it was read, as the limits of automatic changes already did. Reload and save again.
- Docs: server/docs/specs/ai-rights.md
