### Fixed: the liveness pass reads every asset

- The pass and its dry run read only the first 1000 assets that were not plainly alive, names and services
  each, so assets after them were never re-decided: they could not become gone, and their findings stayed
  open. Both now read every such asset, 1000 at a time. The daily bound on assets becoming gone is unchanged
  and counts across the pages.
- Finding the host name of an asset no longer reads every name of the organization for each asset. Migration
  `20270101022816` adds the index `idx_assets_host_lower_name` on `assets`, built concurrently.
- **Upgrade note:** run the migrations. The first pass after the upgrade can change the state of assets that
  were waiting; with "close findings when gone" on, their findings close 1000 per pass.
- Docs: none (the liveness behaviour described to users is unchanged)
