### Changed: dashboards follow a large import sooner

- After a report that touches many assets, the dashboards show the new figures sooner: four assets are counted again at once, only figures that changed are written, and an organization that waits alone gets the whole refresh time instead of 5 of every 30 seconds.
- Upgrade: migration `dash_refresh_faster` replaces two database functions. No figure changes and nothing is counted again.
- Docs: server/docs/architecture/dashboards.md, server/docs/architecture/database-notes.md, server/docs/specs/prepared-cve-figures.md
