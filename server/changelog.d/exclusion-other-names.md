### Changed: an exclusion also counts for the other names of an asset

- A Domain or Repository exclusion now also leaves out an asset that had the excluded name before a rename, that an asset with the name was merged into, or that records it as its host name. Its addresses are left out too. Runs may leave out more targets than before.
- The run and the preview say that another name of the asset is excluded.
- Renaming a repository through import or CI now writes the former name to the history of the asset.
- Two indexes are built without blocking writes. No data is changed.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/architecture/active-probe-gate.md
