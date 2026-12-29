### Added: give findings to the AI agent you connected

- API: a member can give findings to an AI agent they connected themselves, after agreeing to the kind of work (check a finding, write the fix steps). The pages, and the tools with which an agent takes the work and answers, follow.
- One agent at a time works on a finding, the built-in AI check included. The next person hears which agent is on it and who gave it, and can ask for one independent look.
- Work ends with the connection, when the person leaves or may no longer open the finding, and when the finding is closed or leaves scope. The giver or an administrator can stop it. Every end is in the audit log with its cause.
- An administrator can switch work off for one application or for all unverified ones, in the settings for AI applications.
- New permission `ai_work:take`. Every role that may start AI triage gets it.
- New MCP tool `describe_agent`: an agent says what it can do. It gives the agent nothing by itself.
- Upgrade note: this version cannot follow work an agent has already taken. Once a later version lets agents take work, do not run this version against that database again while an agent holds work, neither beside the new servers nor by going back.
- Going back to v0.37.0: stop all open agent work first. Starting the older version does not check this for you: it leaves the work open, and its own AI check of those findings is refused until the work is stopped after the next upgrade. Undoing the database migrations while work is open stops partway: the newer migrations are already undone. Run `openctem-migrate up` with this version's migrations image, stop the work, and try again. Undoing them also forgets what a person chose under "Ask before each comment"; after the next upgrade they set it again.
- Docs: server/docs/specs/agent-work.md, server/docs/architecture/mcp-server.md, server/docs/architecture/ai-analysis.md, server/docs/architecture/authorization-matrix.md
