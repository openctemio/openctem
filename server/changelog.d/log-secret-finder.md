### Changed: one secret finder for tickets, notifications, AI prompts and the log

- Messages, text fields and errors in the platform's log go through the finder that tickets, notifications and AI prompts use.
- Text that is masked already is not reported as a secret again.
- Docs: server/docs/development/logging.md
