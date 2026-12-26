### Fixed: AI applications are told that the proposal tools change data

- `propose_finding_status` and `draft_pentest_finding` were announced as read-only and safe to repeat (`readOnlyHint`, `idempotentHint`), so an application could run them without asking its user. Both are `false` now. What the tools do, and who decides on the result, is unchanged.

Docs: server/docs/architecture/mcp-server.md
