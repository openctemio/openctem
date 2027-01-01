### Changed: a connected AI reads source code with what it has, and helps when it has nothing

- `get_guide` and the downloads hold version 2.8.0 of the skills. The application uses a Git connection it already has without asking. When nothing reads a repository, it gives the complete steps for that application and Git host, one time.
- The same facts about a finding give the same result: a version inside the affected range is real also when no scan has seen it lately, and another result needs new evidence.
- The place of a leaked secret is never opened. Other code than that of the finding never supports "false positive".
- The guides for code, for configuration and for fixing hold the steps for reading a repository.
- Claude Code has shorter commands, such as `/openctem:verify-findings`. After the update the old ones are gone.
- One answer of `get_guide` is under 55,000 bytes (was 50,000).
- Docs: server/docs/specs/agent-skills.md, server/docs/architecture/mcp-server.md
