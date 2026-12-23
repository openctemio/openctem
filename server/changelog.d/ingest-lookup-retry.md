### Fixed: a code scan is stored again after a database error

- When the database could not be read while a code scan was stored, a copy of the same code could get the status of another copy. The scan is now stored again later. If it still cannot be stored after five attempts, the CI run is shown as failed; no finding opens or closes because of it.
- Docs: server/docs/architecture/deduplication.md
