### Added: give findings to the AI agent you connected

- API: a member can give findings to an AI agent they connected themselves, after agreeing to the kind of work (check a finding, write the fix steps). The pages, and the tools with which an agent takes the work and answers, follow.
- One agent at a time works on a finding, the built-in AI check included. The next person hears which agent is on it and who gave it, and can ask for one independent look.
- Work ends with the connection, when the person leaves or may no longer open the finding, and when the finding is closed or leaves scope. The giver or an administrator can stop it. Every end is in the audit log with its cause.
- An administrator can switch work off for one application or for all unverified ones, in the settings for AI applications.
- New permission `ai_work:take`. Every role that may start AI triage gets it.
- New MCP tool `describe_agent`: an agent says what it can do. It gives the agent nothing by itself.
- Docs: server/docs/specs/agent-work.md, server/docs/architecture/mcp-server.md, server/docs/architecture/authorization-matrix.md
