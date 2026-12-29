### Changed: lists and ingest read their assets in one query

- The exposure list, ingest (exposure projection, branch resolution, priority classification), the bulk tag change and the SCIM user list now load the assets or users they name with one tenant-scoped query per batch instead of one query per item. The answer is the same as before: the same tenant filter, merged asset ids still lead to the surviving asset, and the bulk tag change keeps its data-scope check.
- A database error while reading those assets is now logged or returned instead of being treated as an asset that no longer exists.
- Docs: none (internal performance change, no visible behaviour change)
