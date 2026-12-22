### Added: preview of a rule that chooses assets

- `POST /api/v1/assets/selection/preview` (`assets:read`) says what a rule by tag, type, criticality, owner and other inventory fields matches now, inside the caller's data scope: how many assets, how many are out of scope or have no scope entry, and the first 20. It takes the filter of `POST /assets/search` and stores nothing. Scans will use the same rules to choose their targets.
- Docs: server/docs/architecture/asset-selection.md, server/docs/specs/scan-asset-selection.md
