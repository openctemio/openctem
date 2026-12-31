### Changed: Confirm carries the change of an AI application out

- Where a change waits for you, pressing Confirm is enough: OpenCTEM makes the change itself and the page says what became of it. You no longer go back and tell the application to call again.
- If something changed since the page opened, nothing is done: the page shows the change as it is now and marks what differs, for you to confirm again. It runs with the rights the application has at that moment, once, also when you close the page.
- Every call of an application that changes something uses the rights the person has at that moment. If they cannot be read, nothing is changed.
- "See all" lists every record of a change, not only findings.
- A change made only in part answers `partly_done` and starts with "DONE ONLY IN PART".
- A change that needs a sign-in always waits for you, and follows your organization's rules for confirming your identity.
- At most 10 changes of one application wait for you at a time. Once you answered one, its page shows the result and no longer what it was about. Erasing an account removes them all.
- For applications: `waiting` also covers a change that is being made, and has `poll_after_seconds`. The code `used` is gone: a call with a `confirmation_id` returns the stored result and never runs anything.
- `POST /api/v1/mcp-access/confirmations/{id}/approve` needs the `digest` of the confirmation and answers with its result (200, was 204).
- Upgrade: a migration adds columns to one small table. A change that waits for you during the upgrade has to be asked for again.
- Docs: server/docs/specs/agent-press.md, server/docs/architecture/mcp-authorization.md, server/docs/architecture/mcp-server.md
