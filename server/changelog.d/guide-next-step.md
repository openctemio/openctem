### Changed: the guides for AI applications say what follows a check

- `get_guide` and the downloads hold version 2.5.0 of the skills (was 2.0.0). After a list of findings was checked, the application names the one thing to do next, the most urgent first, and asks once. Giving findings to people is proposed, never done by itself.
- `get_guide` with `openctem-verify-findings` holds that table of what follows each result in the same answer, so no second call is needed. The whole answer is about 47 KB.
- A list is worked through to the end, without a question between two parts. A finding that an AI application checked earlier is not checked again when a scan has only seen it again.
- The repository of a code finding is looked for only in the folder the person works in or names, and is only read while findings are checked.
- Docs: the rule on what always waits for the person now says the same everywhere: deleting for good, and widening what may be scanned. This was so already; one page still named more.
- Docs: server/docs/how-to/verify-a-finding-with-an-agent.md, server/docs/specs/agent-tools.md, server/docs/specs/agent-skills.md, server/docs/architecture/mcp-server.md
