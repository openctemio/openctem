### Fixed: a full code scan that nothing would run is no longer accepted

- `POST /api/v1/ci/code-scanning/repositories/{id}/baseline` marked branches as `queued` for a full scan, but nothing runs such a scan yet, so they stayed queued. It now answers 409 with the code `CODE_SCAN_START_NOT_AVAILABLE` and says to run a pipeline on the default branch instead. It changes nothing and writes no audit entry.
- Branches that were marked read as before the request in `GET /api/v1/ci/code-scanning/repositories` and `/repositories/{id}`: `done` when a full scan was completed, else `none`.
- The API reference says that the schedule of these settings is stored and that no full scan runs on it yet.
- **Upgrade note:** a script that calls this route gets 409 where it got 202. No migration and no change to stored data.
- Docs: server/docs/architecture/code-scanning.md, server/docs/rfcs/RFC-091-code-scanning-baseline.md
