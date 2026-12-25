### Changed: A waiting notification says why it was not delivered in the words of the history

- The list of waiting notifications of an organization (`GET /api/v1/notification-outbox`) gives the same short reasons as the notification history of a channel. The server log has the full text once the retries are spent.
- Docs: none (wording only)
