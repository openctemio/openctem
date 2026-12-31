### Added: confirm many findings at once, and choose which

- When a connected AI application asks to change many findings, the confirmation page lists them with a tick box each. One press changes the ticked ones; the others are recorded as not chosen.
- Critical or exploited findings that would close without a fix start unticked.
- Rights and data scope are checked for each finding when it is changed.
- A refusal over the hourly request budget says how long to wait in the body as well (`details.retry_after_seconds`), not only in `Retry-After`.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
