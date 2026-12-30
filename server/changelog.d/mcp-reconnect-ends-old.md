### Fixed: connecting an AI application again leaves no old connection behind

- An application that signs in again with the same key (DPoP) takes the place of its earlier connection, which ends at once and is recorded in the audit log. Before, both stayed in the list.
- A connection on another machine, of another application or in another organization stays. So does one without a key: nothing proves that it is the same machine.
- Claude Code uses no key. Run `claude mcp logout openctem` before you connect it again; that ends the old connection.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md, server/docs/architecture/mcp-authorization.md
