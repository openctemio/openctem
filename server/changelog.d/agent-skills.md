### Added: skills that show your AI application how to work with OpenCTEM

- The new folder `skills/` holds two short instructions in the open Agent Skills format. `openctem-my-work-today` lists what you should work on now and why. `openctem-check-cve` says where a CVE was found, whether a fix is known, and what was not checked; it never takes an empty list for "not affected".
- `skills/README.md` has the steps to install, update and remove them for Claude, Codex, Cursor, VS Code, Copilot CLI, Gemini CLI, OpenCode, Kiro, goose, any other application that reads the open format, and your own agent.
- They only read, and they grant nothing: what an application sees still depends on your rights and on what you allowed when you connected it. No measurement with real models exists yet.
- The folder `skills/` is under the Apache License 2.0. The rest of OpenCTEM keeps the GPL-3.0.
- Docs: server/docs/architecture/mcp-server.md, server/docs/specs/agent-skills.md, server/docs/development/repositories.md, skills/README.md
