### Security: AI tools run with exactly the caller's rights

- The MCP tool registry now has one authorization core (module gate, permission check at call time, result guard, size cap, audit) shared by every caller.
- A new session-bound view of the read tools, for the in-product assistant, accepts only a person's own signed-in session. It reads with the same data scope and administrator rights as that person's REST requests, never more. API keys and MCP connections cannot use it.
- MCP keys and connections are unchanged: they read with the key's scopes and never get administrator rights.
- New audit action `assistant.tool_called`.
- Docs: server/docs/architecture/ai-assistant.md
