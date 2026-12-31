### Added: An AI application says what it concluded about a finding

- With a comment, a connected AI application can now say its conclusion: a real problem, not a real problem, a duplicate, not enough data, a person has to decide, the fix holds or does not. The status of the finding never follows from it.
- The Findings list has a new filter, Checked by AI. A finding counts as checked until something about it changes: its severity, new evidence, a check, a comment by a person, a reported fix or a reopening. Then it is listed as not checked again. While a fix is reported, only a conclusion about the fix counts, or one that says what is missing.
- For applications: `add_finding_comment` takes `result` and `needs`, `list_findings` answers `ai_check` and takes `ai_checked`.
- Findings of pentests, bug bounty programs, red teams, incidents and threat intelligence take no result.
- Upgrade: a migration adds one empty table and triggers. No stored data changes and the API does not have to stop.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md, server/docs/architecture/list-query-contract.md, server/docs/architecture/database-notes.md, server/docs/how-to/verify-a-finding-with-an-agent.md
