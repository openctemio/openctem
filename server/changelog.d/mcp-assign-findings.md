### Added: assign findings through a connected AI application

- `update_findings` takes `assignee` for each finding, with a status or without
  one: `me`, `none`, or `asset_owner` for the person or team that owns the asset.
- It needs the right to assign findings, and follows the organization's choice for
  AI about assigning. Giving a finding to its owner can start work on it, so it
  also follows the choice about changing a status.
- Where an asset has no owner, or more than one, nobody is chosen and the answer
  says so. It never names the person who has a finding.
- A migration adds the nullable column `team_added_id` to `mcp_ai_changes`.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md
