### Added: remediation tasks and the state of a request for connected AI applications

- `list_tasks` and `get_task` read remediation tasks with their findings and tickets. They need the new scope `mcp:tasks.read`; existing connections read no task until you allow it when the application asks.
- `get_status` tells an application what became of a request it filed or a confirmation it is waiting for.
- The MCP server also speaks protocol revisions `2025-06-18` and `2025-11-25`. Applications that use `2024-11-05` are not affected.
- Docs: server/docs/architecture/mcp-server.md, server/docs/architecture/mcp-authorization.md
