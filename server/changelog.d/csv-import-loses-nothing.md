### Fixed: CSV asset import reports every row and completes existing assets

- A file with more than 100000 rows is now refused before anything is written. Before, the rows over the limit were dropped and the answer was 200.
- A row whose asset exists now fills its empty description, missing properties and owner and adds its tags, instead of being skipped. It never writes over a value; differences are listed in `conflicts`. Only assets in your data scope are changed.
- A new asset that a scope exclusion covers is no longer created, and imported assets carry the discovery source `import`.
- The answer adds `rows_failed`, `conflicts`, `conflicts_total` and `columns_ignored`. A `properties` cell that cannot be read is reported instead of ignored, and the error list is bounded.
- New optional columns: `criticality` and `owner`.
- Docs: server/docs/architecture/asset-schema.md#csv-import
