### Fixed: an archived or retired asset that is seen again is no longer hidden

- When an archived or retired asset proves to be in use more than a day later (a scan or imported file reports a finding on it, it answers a web, certificate or port scan, or a CI run scans the repository), the asset and its findings are visible and counted again, labeled "Archived, seen again" or "Retired, seen again". Before, a machine that was still running stayed out of every list with its open findings.
- Your decision is not undone: the archive or the exclusion stays, and so do the scan rules. The Findings tab of the asset asks whether to bring it back or keep it hidden; kept hidden, it is not asked about again.
- A mere listing does not count: name lookups, certificate logs, a code host's repository list, inventories, syncs of another platform, and files of scans older than the archive.
- Two limits: an asset known only through a sync of another platform, and a repository that only a sensor scans without finding anything, stay hidden.
- Searching the exclusions for an asset also finds the wildcard or range that covers it.
- **After the upgrade** archived or retired assets that were in use in the meantime come back into lists and figures, with their open findings, within a few minutes. Expect higher counts that day. An installation without archived or retired assets sees no change. No finding is reopened, no ticket moves and nothing is announced for it: findings that a retired exclusion closed before the upgrade reopen only when somebody ends the exclusion.
- **To answer for many at once**, select the assets labeled "seen again" in the inventory (archived ones show with the status Archived) and choose Keep hidden or Bring back under More actions, at most 100 at a time. A retired asset is brought back by ending its exclusion on the Scope page.
- API: `out_of_scope_kind` has two more values, `archived_seen` and `retired_seen`. New `POST /api/v1/assets/bulk/keep-hidden` (`assets:write`, at most 100 assets).
- Migrations `20261224184500_asset_seen_again` and `20261224184501_asset_seen_again_validate`: two nullable columns on assets, one date in the one-row table `scope_effects_cutover`, a wider check constraint and one function. No rewrite; the API can keep running.
- Docs: server/docs/architecture/out-of-scope.md
