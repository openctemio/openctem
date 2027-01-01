### Changed: limits on the confirmations an AI application may ask for

- Where a change asks first, an AI application may leave at most 20 unanswered or refused in an hour, next to the 10 that may wait at a time. Those the person approves do not count toward the 20. Over a limit nothing is changed, and the application is told how many wait, where to answer them, when the first of them ends and how long to wait. Changes that run at once keep their own limits.
- Both limits are for each application, person and organization. Connecting the application again does not start a new count.
- Asking again for a change that already waits gives the same confirmation link instead of a new one. When what the page shows has changed since, or less than 2 minutes are left, the earlier link ends and a new one takes its place.
- Docs: server/docs/specs/ai-acts.md, server/docs/specs/agent-press.md, server/docs/architecture/mcp-authorization.md
