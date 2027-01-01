### Added: connect an AI application that runs on another machine

- Settings, Outside AI apps (MCP), Connect asks where the application runs. For a virtual machine, a machine over SSH or a container, the steps begin with a check of that machine, and the sign-in is brought back by hand or over SSH.
- For Claude Code the ways to sign in stand side by side: paste the address (also inside a Claude that already runs), through SSH, on that machine itself, or with a code.
- The permission page says it too, where the browser goes back to its own computer: the next page does not load, and its address goes into the terminal.
- Run from start to end with Claude Code 2.1.358, Codex 0.180.0 and OpenCode 1.19.6. The page says so for every application it was not tried with.
- In several organizations, the steps ask which one you connect and name each connection after it, for example `openctem-example-org`, so that one does not replace the other.
- When **Allow** cannot be pressed on the permission page, the page says why and who can change it.
- "It does not connect?" begins with "You pressed Allow, but the application still waits".
- Where the public address has no https, the page says to put https in front of the installation.
- **Test connection** says when you allowed an application and it never received the answer. Only the person who allowed it sees this.
- API: `GET /api/v1/mcp-access/my-connections` gains `not_received`.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
