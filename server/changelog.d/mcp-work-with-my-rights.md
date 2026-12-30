### Changed: an AI application can do what its person may do

- The commands for Claude Code, Codex and Gemini CLI now ask for `mcp:read mcp:write`: whatever the person may do. Copilot CLI asks for reading only.
- The sign-in page asks how much of it the application gets: whatever you may do, work on findings, reading, commenting and proposing, or reading only. An application that nobody vouches for starts at reading only.
- The person's role and the scopes that the organization allows stay the limit. Deleting, scanning, sending data out and changing many at once still wait for the person.
- An application connected before gets nothing more by itself. Settings, Outside AI apps (MCP), Connect shows the two commands to remove it and connect it again.
- API: `GET /api/v1/oauth/requests/{id}` gains `access_levels` and `access_level`, its approval the optional `access_level`, and `GET /api/v1/mcp-access/status` gains `to_reconnect`.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md, server/docs/architecture/mcp-authorization.md
