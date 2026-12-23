### Behaviour change: exposures of out-of-scope assets are left out of lists and the attack surface

- The attack surface page's open exposures, top risks and changes, the exposure lists and their counts, and new daily risk snapshots leave out exposures of assets that are not yours, retired or archived. The exposure list says how many are hidden and why ("Out of scope hidden: 15 archived, 4 retired") with Show. Exposures of an asset that only must not be scanned are in its default view, labeled "Do not scan". An asset's own page still lists them.
- API: `out_of_scope=exclude|only|include` on `/exposures` and `/attack-surface/exposures`, `exclude` by default. **Send `out_of_scope=include` for the old result.**
- API: a row has `asset_out_of_scope_kind` and `asset_out_of_scope`; `/attack-surface/exposures/stats` has `out_of_scope_reasons`.
- Docs: server/docs/architecture/out-of-scope.md
