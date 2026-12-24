### Fixed: imports no longer slow down after most findings were deleted

- After most findings of an installation were deleted, each batch of the next import could take longer than the one before until the database refreshed its statistics. The import now has them refreshed in this case too, also for the dashboard's queue of changed assets.
- **Upgrade note:** migration `growing_stats_recorded_as_empty` replaces one function and changes no table.
- Docs: server/docs/architecture/database-notes.md, server/docs/deployment/database-roles.md
