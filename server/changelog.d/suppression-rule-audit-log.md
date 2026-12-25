### Fixed: every step of a suppression rule is in the audit log

- The organization's audit log now has an entry when a suppression rule is created, edited, rejected, reaches its end date, or is approved at creation by its requester. Approval, review and deletion were there already.
- When a rule was saved but its requester's own approval failed, creating it answers with the saved rule, waiting for approval, instead of an error.
- A rule that still waits when the organization lets one person decide can be approved by another person. Nobody could approve it before. The console says so when the exception is saved, and says when it was approved at once.
- The note and the rejection reason are not copied to the audit log. In names and patterns, secrets in a known format are masked.
- Docs: docs/architecture/suppression-rules.md
