### Fixed: a wide permission in the MCP list also covers the narrower ones

- When an organization lists the permissions AI applications may get, a wide one now also allows the narrower ones inside it. An application that asks for "Read findings" can connect where the list has "Read what you may read yourself". "Make changes you may make yourself" includes "Work on findings for you".
- **Upgrade note:** for administrators with such a list: an active connection whose permission was inside a listed one, and did nothing because the list did not name it, works again with what its person agreed to and may still do. It works without asking its person first only when the list names the permission for that itself. Ended and expired connections stay ended. You can end connections under Settings > Outside AI apps (MCP).
- **Upgrade note:** an organization that took "Comment, report fixes, send requests" off its list but left "Make changes you may make yourself" on it allows everyday work again after the update; to stop it, untick both. The migration log names these organizations by id.
- Docs: server/docs/architecture/mcp-authorization.md
