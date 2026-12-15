### Added: full-coverage synthetic seed for review stacks

- `seed -profile full|volume|fill|report` fills a disposable stack with synthetic data in every
  feature: people in every role, assets of every registry type, every tenant write operation of
  the API contract (required fields, then every field with edge-case values), and a schema-driven
  filler for tables without a write API. `volume` gives one organization production-like row
  counts; `report` writes per-table coverage, filled columns, database size and slow statements.
- Writes only into `seedfull-*` organizations whose members all have synthetic addresses, and
  only to a loopback database unless told otherwise. Development tool; nothing changes for
  installed systems.
- Docs: server/scripts/seeds/README.md
