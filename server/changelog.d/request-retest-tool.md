### Added: a connected AI application can ask for a re-check of findings

- New tool `request_retest`, found with `find_tools`: it asks for a re-check of up to 50 findings in the person's name, as "Retest now" does, and needs the same right (`findings:verify`). The platform takes the check and the target from the finding; a call can name neither.
- The answer says first that a clean check can close a finding as fixed. For each finding it says whether a check started, or why not: one runs already (and which), checked a moment ago, too many checks at once, out of scope, no sensor, nothing to check it with.
- Retesting the findings of several vulnerabilities at once now counts a finding whose check still runs as running, not as refused by the waiting time, and one for which no sensor has the template as "no sensor".
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md, server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md
