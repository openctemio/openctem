### Added: each organization has its own MCP address

- An AI application can be connected to several organizations side by side: each has its own address, `/api/v1/mcp/o/<id>`, with its own sign-in and connection.
- Connect an app lets a member of several organizations choose one and shows that organization's address and commands.
- A token or API key of one organization is refused at another organization's address. Existing connections at the shared address keep working.
- Upgrade: no data change and no restart beyond the usual one.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
