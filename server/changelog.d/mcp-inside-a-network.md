### Fixed: well-known AI applications connect to an installation without a way to the internet

- An AI application names itself by a page of its publisher, which the server reads when a person signs in. A server inside a network could not read it and answered "Cannot connect the application". It now uses a copy: the page as it last read it, at most 90 days old, or the copy that comes with the release for Claude Code, Claude and Visual Studio Code. The published page still comes first, and a publisher that withdrew it is refused.
- Tried with Claude Code 2.1.358 against a server without a way out: it signed in, connected and renewed its connection. Where a network drops the traffic without an answer, the first sign-in waits about 2 seconds. For Visual Studio Code only this was tried: the server accepts its identity from the copy.
- The consent page says when a copy was used and from which day, and the audit entry of the approval records it. A copy approves nothing: an administrator still approves the publisher.
- Where only the outbound proxy can look up public names, the server now reads these pages through the proxy. `claude.ai` and `vscode.dev` are known sign-in services; other names belong on the list of names the proxy may look up.
- API: `GET /api/v1/oauth/requests/{id}` gains `document` and `document_date`.
- The guide says which applications need an address the internet can reach (custom connectors of claude.ai, Claude Desktop, Cowork and the mobile apps, on port 443) and which work with an internal one (Claude Code on a computer).
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
