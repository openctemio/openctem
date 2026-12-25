### Changed: an exclusion also counts for the other names of an asset

- A Domain or Repository exclusion now also leaves out an asset that had the excluded name before a rename, that an asset with the name was merged into, or that records it as its host name. Its addresses are left out too. Runs may leave out more targets than before.
- The run, the preview and the asset page say which name it was and link to the exclusion. Someone who may not see exclusions reads only that another name is excluded.
- Mark out of scope shows how many more assets an exclusion leaves out this way.
- The asset page of an address says when an excluded name leaves it out.
- An asset is only renamed together with the history entry that keeps its former name, for reports, edits, repository imports and CI.
- API: `excluded_by` in `GET /assets/{id}/attribution`; `other_name` and `known_as` in the rules of a run and a preview; `other_names` and `other_names_sample` in `POST /scope/exclusions/bulk/preview`.
- Two indexes are built without blocking writes. No data is changed.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/architecture/active-probe-gate.md
