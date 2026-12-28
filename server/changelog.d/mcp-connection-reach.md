### Added: an application can tell what its connection sees

- `about_connection` has three new fields: `data_scope` (`all_organization` or `own_groups`), `visible_assets` (how many assets the connection sees, only with the right to read assets) and `sign_in_flow` (`browser` or `device`). A missing field means "unknown".
- Docs: server/docs/architecture/mcp-server.md, server/docs/specs/agent-skills.md
