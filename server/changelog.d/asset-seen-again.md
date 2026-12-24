### Fixed: an archived or retired asset that is seen again is no longer hidden

- When a source reports an asset more than a day after it was archived or retired, the asset and its findings are visible and counted again, labeled "Archived, seen again" or "Retired, seen again". Before, a machine that was still running stayed out of every list with its open findings.
- Your decision is not undone: the archive or the exclusion stays, and so do the scan rules. The Findings tab of the asset asks whether to bring it back or keep it hidden; kept hidden, it is not asked about again.
- **After the upgrade** some archived or retired assets, and their findings, may come back into lists and figures.
- API: `out_of_scope_kind` has two more values, `archived_seen` and `retired_seen`. New `POST /api/v1/assets/bulk/keep-hidden` (`assets:write`, at most 100 assets).
- Migrations `20261224184500_asset_seen_again` and `20261224184501_asset_seen_again_validate`: two nullable columns, a wider check constraint and one function. No rewrite; the API can keep running.
- Docs: server/docs/architecture/out-of-scope.md
