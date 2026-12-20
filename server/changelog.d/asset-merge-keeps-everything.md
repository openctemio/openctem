### Fixed: merging assets keeps what the merged asset knew

- A merge now folds the merged asset into the kept one instead of carrying over only the crown-jewel flag: tags and compliance scope are united, properties are deep-merged, empty fields are filled, flags and first/last seen take the stronger value, and state history is copied onto the kept asset.
- Criticality, owner, exposure and data classification are decided again from the per-source records that moved, so a person's edit wins. Values the one row cannot hold together are kept side by side in the merged asset's alias record.
- The merged asset's id is kept as an alias (new table `asset_aliases`): old links and history open the surviving asset. Applies to reviewed merges, the canonical-name merge and the repository-identity merge.
- Migration: adds the table `asset_aliases`; changes no existing data, no downtime.
- Docs: server/docs/architecture/deduplication.md
