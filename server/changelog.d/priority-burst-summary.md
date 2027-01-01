### Fixed: a burst of P0 escalations is summarized, not dropped

- Past 50 findings per organization raised to P0 within an hour, the others
  were recorded without any notification. They are now told in a summary
  message with their number and a link to the list, on every channel that
  receives priority escalations.

Docs: server/docs/architecture/notification-system.md
