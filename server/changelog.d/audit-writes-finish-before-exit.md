### Fixed: a stop of the server no longer drops audit events of results

- When the server stops, it now lets the audit events and sensor totals of the last results reach the database, inside the time of `SERVER_SHUTDOWN_TIMEOUT`. Before, a write under way was lost without a trace. What does not end in time is logged with its number and kind.
- A release of held results that runs at that moment is ended; the periodic run picks it up.
- Docs: server/docs/configuration/environment-variables.md
