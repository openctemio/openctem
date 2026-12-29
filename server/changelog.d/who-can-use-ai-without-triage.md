### Fixed: "Who can use AI" opens with AI triage turned off

- An organization for which the platform administrator switched the module AI triage off could not open Settings, AI, "Who can use AI". Since every AI application on `/api/v1/mcp` needs its person on that list, such an organization had no way in the console to let one work. The page now follows no module; only owners and administrators open it, as before.
- Settings, Outside AI apps (MCP), tab Connect, and the page where a person allows an application now say when this person is not on the list: the application gets no answers until an owner or administrator adds them. Who may change the list gets a link to it. Connecting is not blocked.
- Docs: server/docs/specs/ai-access-list.md, server/docs/architecture/mcp-server.md, server/docs/how-to/connect-your-ai-over-mcp.md
