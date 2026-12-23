### Added: administrators are told when an integration's destination changes

- When a notification channel, webhook, event-forwarding (Splunk HEC) or ticketing integration is added, or sends somewhere else, the organization's other active owners and administrators get an in-app notice with who changed it, which integration and the new host. A full address, path, token, chat id or recipient address is never shown or logged.
- Several changes by one person within ten minutes are one notice that lists each integration with its last host (up to 20, then how many more).
- Editing a name, severities or template sends nothing; the person who made the change is not told. No permission or approval changes.
- A short notification with several lines keeps its "Show more" on a narrow screen.
- Docs: server/docs/architecture/notification-system.md
