### Fixed: changing the status of many assets leaves a record on each of them

- Archiving, activating or deactivating several assets at once now writes an entry in the history of each asset, like the change of a single one. Before, only the audit log named them. The entry says who did it, and the reason if one was given.
- `POST /api/v1/assets/bulk/status` and `POST /api/v1/assets/{id}/activate`, `/deactivate`, `/archive` accept an optional `reason` (at most 500 characters). The history lists return `via` when an AI agent or an API key made the change.
- An asset that already has the status gets no entry.
- Upgrade: three migrations add an empty column and an index to `asset_state_history`; no row changes. Changes made earlier are not added to the history; they are still in the audit log.
- Docs: server/docs/architecture/change-detection.md
