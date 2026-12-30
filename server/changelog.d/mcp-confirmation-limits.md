### Changed: limits on the confirmations an AI application may ask for

- An AI application may have at most 5 changes waiting for a person to confirm, and at most 20 unanswered or refused in an hour. Those the person approves do not count toward the 20. Over a limit it is told how long to wait, and nothing is changed.
- The limits are for each application, person and organization. Connecting the application again does not start a new count.
- Docs: server/docs/architecture/mcp-authorization.md
