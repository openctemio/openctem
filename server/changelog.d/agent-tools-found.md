### Added: a connected AI application finds the tools it needs

- The tool list now holds only the tools of a normal day. An application finds the others with `find_tools` and runs them with `read_with` or `change_with`. Every existing tool name still answers.
- Two new kinds of access: "Read for you" and "Work for you". They follow what you may do yourself, without administration, approvals and secrets, and an application does not start your organization's own AI. Existing connections keep what you allowed; deleting, scanning, sending data out and changing many at once always wait for you.
- When an application asks to connect, you can take "Read for you" away and leave it only the parts it names. Your choice is kept for the next sign-in, and the list of connected applications shows it.
- A change that waits for you is shown on one card: what changes from which value to which, what follows, who receives data and whether it can be undone.
- Docs: server/docs/architecture/mcp-server.md, server/docs/specs/agent-tools.md
