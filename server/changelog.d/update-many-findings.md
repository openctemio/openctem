### Added: an AI application can change up to 200 findings in one call

- `update_findings` takes `changes: [{finding_id, status, reason}]`: each finding with its own status and reason. It confirms findings as real or starts work on them, as before. The earlier shape for one finding still works.
- A list is done only where the change is made at once. It needs `findings:bulk_update` and counts as "many at once": where the person is asked first, or the organization asks for or forbids that kind, nothing changes and the answer says to send one finding in each call.
- Every finding is checked on its own (rights, data scope, lifecycle). One that cannot change is named with its reason and the others change; the call then answers `partly_done`.
- One application now changes at most 2,000 records a day, on top of the limits on calls.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md
