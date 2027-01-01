### Fixed: a large CSV asset import no longer times out halfway

- `POST /api/v1/assets/import/csv` writes new rows in batches of 500, so a file
  of several thousand rows finishes within the request time limit.
- The upload is read completely before the first write: an upload that breaks
  off imports nothing, and a body over 50 MB answers 413.
- An import that runs out of request time answers 503 `IMPORT_UNFINISHED` with
  the counts of what it wrote; sending the same file again continues. The
  result also reports `rows_read`.

Docs: server/docs/architecture/asset-schema.md
