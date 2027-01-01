### Added: An AI application says what it concluded about a finding

- With a comment, a connected AI application can now say its conclusion: a real problem, not a real problem, a duplicate, not enough data, a person has to decide, the fix holds or does not. It also says how it knows it. The status of the finding never follows from it.
- A finding has one current conclusion, whichever AI checks it. A later one replaces it only by fixed rules, and the application is told which one stands. Real against not real is marked as disputed for a person.
- The Findings list has a new filter, Checked by AI. A finding counts as checked until something about it changes: its severity, new evidence, a check, a comment by a person, a reported fix or a reopening. Then it is listed as not checked again. While a fix is reported, only a conclusion about the fix counts, or one that says what is missing.
- For applications: `add_finding_comment` takes `result`, `known_by` (required with real, false_positive, fix_holds and fix_fails), `needs` and `new_evidence`; `list_findings` and `get_finding` answer `ai_check`, and `list_findings` takes `ai_checked`.
- Findings of pentests, bug bounty programs, red teams, incidents and threat intelligence take no result.
- Upgrade: a migration adds one empty table and triggers, one of them on a change of a recorded version. No stored data changes and the API does not have to stop.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md, server/docs/architecture/list-query-contract.md, server/docs/architecture/database-notes.md, server/docs/how-to/verify-a-finding-with-an-agent.md
