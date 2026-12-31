### Added: an AI application can change up to 200 findings in one call

- `update_findings` takes `changes: [{finding_id, status, reason}]`: each finding with its own status and reason. It confirms findings as real or starts work on them, as before. The earlier shape for one finding still works.
- A list is done only where the change is made at once. It needs `findings:bulk_update` and counts as "many at once": where the person is asked first, or the organization asks for or forbids that kind, nothing changes and the answer says to send one finding in each call.
- Every finding is checked on its own (rights, data scope, lifecycle). One that cannot change is named with its reason and the others change; the call then answers `partly_done`.
- An application can work through a long list of findings without being stopped: status changes, comments and asking for an approval no longer count against the 100 changes an hour and 500 a day. They are bounded by 50,000 changed records a day and the request budget. Every other change keeps those limits.
- A refusal over a limit says how long to wait (`retry_after_seconds`) and is marked retryable.
- The people concerned get one notice for a list, not one for each finding.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md
