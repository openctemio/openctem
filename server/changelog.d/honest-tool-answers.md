### Changed: An AI application hears when no tool does a job, and where the person does it

- `find_tools` no longer offers unrelated tools for a job no tool does. Asked to run a scan, create a fix task, decide a request or delete something, it says so and links the page where the person does it. Other tools that only share a word come with that warning.
- Asked for a file, an application gives a link: `list_findings` answers with `console_url`, the Findings page with the same filter, where the person exports it.
- The built-in guides are version 2.6.0. They set many findings in one call, each with its own reason, and call urgent what has priority P0 or is known to be exploited, whatever the severity.
- Docs: server/docs/specs/agent-tools.md, server/docs/architecture/mcp-server.md
