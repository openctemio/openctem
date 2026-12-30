### Behaviour change: members can read the knowledge AI uses

- The built-in Member role has `ai_knowledge:read`: members read the texts that are
  approved, in use and open to them. Custom roles do not change.
- A folder marked restricted is read only by the teams it names. One that is open
  to the whole organization stays with `ai_knowledge:manage`; to open it, name teams
  or change its class. Custom roles with `ai_knowledge:read` follow the same rule.
- Without `ai_knowledge:manage`, lists and pages name only folders and texts that
  are approved, in use and open to the caller.
- **Upgrade note:** owners and administrators of organizations with such folders get
  one notice. Before the upgrade, check the folders for the whole organization, or
  limit them to teams.
- Docs: server/docs/architecture/ai-knowledge.md
