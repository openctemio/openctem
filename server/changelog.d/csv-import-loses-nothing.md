### Fixed: CSV asset import reports every row and completes existing assets

- One file holds at most 25000 rows (it was 100000). A longer file is refused before anything is written; split it. Before, the rows over the limit were dropped and the answer was 200, and a long file could stop at the request time limit at the same row each time it was sent.
- A row whose asset exists now fills its empty description, missing properties and owner and adds its tags, instead of being skipped. It never writes over a value; differences are listed in `conflicts`. Only assets in your data scope are changed.
- A new asset that a scope exclusion covers is no longer created, and imported assets carry the discovery source `import`.
- The answer adds `rows_failed`, `conflicts`, `conflicts_total` and `columns_ignored`. A `properties` cell that cannot be read is reported instead of ignored, and the error list is bounded.
- New optional columns: `criticality` and `owner`.
- Docs: server/docs/architecture/asset-schema.md#csv-import
