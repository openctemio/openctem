### Fixed: the Compose install runs the current Tenable.sc connector

- The bundled Tenable.sc connector moves from v0.3.0 to v0.4.0. v0.3.0 could report findings as fixed when Tenable rotates its data. If you set `TENABLE_CONNECTOR_VERSION` in `.env`, that version still wins.
- The default now follows the connector release the platform is built with, and a check fails when a Compose file names another one.
- Docs: server/docs/architecture/versioning-and-releases.md
