### Fixed: relationship suggestions

- Generating suggestions no longer removes pending ones it did not make, such
  as those from CI runs, and keeps what a person dismissed or changed.
- Approving a suggestion, or changing its type, now applies the same asset type
  rule as a relationship made by hand. A suggestion whose pair is not allowed
  cannot be approved; change its type or dismiss it.
- "Approve all" marks a suggestion approved only when its relationship exists.
  It reports how many were created and which stay pending.
- Dismissing, changing the type and generating suggestions are recorded in the
  audit log.
- Migration: adds a column saying who made each suggestion. Additive, no API
  stop. Existing suggestions from CI runs are marked as such.
- Docs: server/docs/architecture/security-overview.md
