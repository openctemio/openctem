### Changed: AI applications cannot use the product's name, and requests show their publisher

- An AI application whose name starts with the product's name can no longer ask for access, unless your organization registered it or the operator trusts its publisher. Existing connections keep working.
- A status change or pentest draft proposed by an AI application now shows the host that publishes the application next to its name.
- A fixed rule keeps administration, credentials, sensors, deletion and approvals out of the connections of AI applications (MCP). No current permission changes.
- Docs: server/docs/architecture/mcp-authorization.md
