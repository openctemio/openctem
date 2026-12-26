### Added: a guide to let your own agent verify a finding

- The guide shows how to register an agent, connect it, what it can and cannot do with a finding, and how to disconnect it. The agent works with your rights: you confirm each comment, and another person decides a proposal.
- `get_finding` over MCP names the target of a finding on its own: `target` (a web address, or a host with its port) and `target_protocol`, `unknown` when the scanner named none. Both are left out for a finding in code and for an address too long to be sent whole.
- One test walks the whole way over HTTP, from registering the agent to disconnecting it.
- Docs: server/docs/how-to/verify-a-finding-with-an-agent.md, server/docs/specs/verify-a-finding.md, server/docs/architecture/mcp-server.md
