### Changed: limits on the confirmations an AI application may ask for

- An AI application may have at most 5 changes waiting for a person to confirm, and may ask for at most 20 confirmations an hour. Over a limit it is told how long to wait, and nothing is changed.
- The limits are for each application, person and organization. Connecting the application again does not start a new count.
- Docs: server/docs/architecture/mcp-authorization.md
