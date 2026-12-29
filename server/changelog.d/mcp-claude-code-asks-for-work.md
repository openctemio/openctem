### Fixed: Claude Code can comment, report fixes and file requests

- Claude Code asked for reading only, so its tools to comment, to propose a false positive and to report a fix never appeared, and signing in again did not change that. The command under Settings, Outside AI apps (MCP), Connect now asks for both. The sign-in page shows it, each person allows it or not, and the policy of the organization still limits it. For reading only, name `mcp:read` alone.
- Connected earlier? Remove the connection and add it again with the new command. Codex: `codex mcp login openctem --scopes mcp:read,mcp:work`.
- The command works in bash, zsh and PowerShell 7.3 or later.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
