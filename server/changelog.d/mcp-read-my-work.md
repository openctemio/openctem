### Added: a connected AI application can answer "what is waiting for me"

- `my_work` now covers more than pentest campaigns: the Inbox counts, findings by deadline, your requests and what was decided about them, requests you may decide, and your remediation tasks. It names what the connection may not read.
- `get_finding` takes `include` for the priority, the possible moves, requests, retests, the ticket and the remediation task.
- Findings carry their deadline and a link to their page.
- For connected applications `list_findings` starts with the filters of the Findings page and says in `left_out` how many findings they hide. API keys and calls with `updated_after` work as before.
- Docs: server/docs/architecture/mcp-server.md
