### Changed: Docker Compose passes the ingest and connection settings of .env to the API

- `INGEST_*`, `DB_MAX_OPEN_CONNS`, `DB_MAX_IDLE_CONNS` and `DB_INGEST_MAX_CONNS` in `.env` now reach the API. Before, they needed an extra Compose file and did nothing in `.env`. Unset values keep the API's defaults.
- **Upgrade note:** check `.env` for these names before you upgrade. A value that had no effect until now takes effect, and the API refuses to start on one it cannot read, such as `INGEST_WORKERS=four`. `INGEST_COVERAGE_AUTO_RESOLVE`, `INGEST_SOURCE_RESOLVE` and `INGEST_VEX` decide what scan results may close.
- `.env.example` says that `POSTGRES_MEMORY_LIMIT` (4 GB by default) limits the database whatever the size of the host.
- Docs: https://docs.openctem.io/install/sizing/
