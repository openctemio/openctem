### Added: Instructions with which an AI application finishes the work, not only answers

- Six more skills come with the server. `openctem-verify-findings` checks findings one by one until none is left, with the evidence each kind of finding needs, and goes on where it stopped. The others fix findings, look into an asset, write up findings, write the weekly report, and help with the first connection. People still decide what is closed, accepted or a false positive.
- All skills also work for a team that tracks its findings in Jira only, and for both systems together.
- `get_guide` returns the instructions first and each further file on request (`file`), so an application reads only what it needs.
- An application that connects is told never to repeat or use an API key, password or token from a conversation or a result. It tells the person to delete a pasted key and to connect by signing in.
- Docs: [spec](docs/specs/agent-skills.md), [MCP server](docs/architecture/mcp-server.md#skills-for-connected-applications), [verify a finding with an agent](docs/how-to/verify-a-finding-with-an-agent.md)
