### Fixed: a first large import no longer slows down with every batch

- On a new installation each batch of a first import took longer than the one before, until the database refreshed its statistics about a minute later. The import now has them refreshed as it grows: 20,000 findings are stored in 22 to 27 seconds instead of 25 to 52 with one worker, and in 7 to 9 instead of 12 to 45 with four.
- **Upgrade note:** migration `refresh_growing_table_stats` adds one function and changes no table. If the API and the migrations use different database roles, run this release's `least-privilege-roles.sql` again after the upgrade, as for every release.
- Docs: server/docs/architecture/database-notes.md, server/docs/deployment/database-roles.md
