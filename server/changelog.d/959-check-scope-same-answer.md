### Security: `check_scope` gives the same answer as the scan gate for excluded targets

- The MCP tool `check_scope` now asks the scope check a scan asks, and refuses whatever that check refuses (reason `excluded` for an excluded target).
- A target that no scope entry covers is now refused with the reason `not_decided` (it was `no_scope_entry`). An application that compares that code should look for the new one.
- Docs: server/docs/specs/verify-a-finding.md, server/docs/how-to/verify-a-finding-with-an-agent.md, server/docs/rfcs/RFC-062-mcp-authorization.md.
