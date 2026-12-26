### Fixed: people who may only request a decision can do it through a connected AI application

- `propose_finding_status` takes `findings:request` as well as `findings:write`, the same as the console. The built-in roles Fixer and Fix lead can now ask for a false positive or an accepted risk through their application. Another person still decides.
- An application that has no access to requests yet asks its person for it once.
- Every REST route now has a recorded decision: the MCP tool that does the same, or the reason why there is none.
- Docs: server/docs/specs/mcp-connected-work.md
