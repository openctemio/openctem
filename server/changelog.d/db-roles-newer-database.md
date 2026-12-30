### Fixed: an older release no longer re-grants database rights on a newer release's database

- Starting an older release's Compose stack on an upgraded database stopped at `migrate`, but the `db-roles` job had already run: its rules granted the API and console roles rights the newer release had taken away. A new one-shot job, `db-check`, now runs first and refuses a database with a migration the release does not ship; nothing is changed. `./backup.sh restore` makes the same check before it replaces the database.
- `openctem-migrate check` is the command behind it. Run it before `least-privilege-roles.sql` when you run that script by hand (Helm, an external database).
- **Upgrade note:** take the Compose file and the images from the same release. The protection starts with this release: after a downgrade to an earlier one, start the newer release again to restore the rights.
- Docs: server/docs/deployment/database-roles.md, server/docs/deployment/docker.md
