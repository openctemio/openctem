### Security: an AI application's calls are read exactly and always audited

- An MCP tool or prompt that gets an argument it does not have refuses the call (`invalid_argument`) with a text that names the argument and lists the ones it takes. Names count only as `tools/list` spells them.
- Every call is answered and audited: also one that fails inside the server, one with a very large page number, and, a limited number per connection, calls of a tool or prompt that does not exist.
- The audit entry of a call is bounded and holds ids and filter values only, never free text.
- The MCP endpoint reads at most 1 MB per call and answers `413` to a larger one.
- **Upgrade note:** an application that sends arguments a tool does not list is refused, `tenant_id` included. The names are in `tools/list`.

Docs: server/docs/architecture/mcp-server.md
