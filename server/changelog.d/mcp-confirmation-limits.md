### Changed: limits on the confirmations an AI application may ask for

- An AI application may have at most 10 changes waiting for a person to confirm, and at most 20 unanswered or refused in an hour. Those the person approves do not count toward the 20. Over a limit nothing is changed, and it is told how many wait, where to answer them, when the first of them ends and how long to wait.
- Asking again for a change that already waits gives the same confirmation link instead of a new one. When what the page shows has changed since, or less than 2 minutes are left, the earlier link ends and a new one takes its place.
- The limits are for each application, person and organization. Connecting the application again does not start a new count.
- Docs: server/docs/architecture/mcp-authorization.md
