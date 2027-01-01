### Added: findings say when they last changed and who changed them

- `GET /api/v1/findings` and `GET /api/v1/findings/{id}` return `last_change`: when, who, the type of change, and the
  status or severity before and after. It is read from the finding's timeline. `updated_at` is unchanged: every rescan
  writes it, so it does not say that anyone changed the finding.
- Campaign findings have no `last_change`. Neither has a finding whose timeline records no change.
- No migration.
- Docs: server/docs/specs/reviewer-and-fixer.md
