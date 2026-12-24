### Fixed: every step of a suppression rule is in the audit log

- The organization's audit log now has an entry when a suppression rule is created, edited, rejected, reaches its end date, or is approved at creation by its requester. Approval, review and deletion were there already.
- When a rule was saved but its requester's own approval failed, creating it answers with the saved rule, waiting for approval, instead of an error.
- Docs: docs/architecture/suppression-rules.md
