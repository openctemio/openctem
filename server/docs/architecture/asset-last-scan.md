# When an asset was last scanned

A risk score of 0 has two very different causes: a scan looked and found
nothing, or nobody looked. The console never shows the second as the first. This
page says how the platform tells them apart.

Related: [asset-risk-score.md](asset-risk-score.md) (the score itself),
[asset-coverage.md](asset-coverage.md) (the coverage ledger),
[asset-freshness.md](asset-freshness.md) (attribute classes),
[scan-run-log.md](scan-run-log.md).

## What counts as a scan

A check that reached the asset itself. The time is computed when it is read,
from the traces scans already leave (`pkg/domain/assetlist/last_scan.go`); no
column stores it, so it cannot go stale:

| Trace | Counts when |
|---|---|
| `asset_coverage` | a check finished on the asset; name look-ups (`dns.*`) and checks that do not apply are left out |
| `asset_attribute_freshness` | the class is observed by probing the asset, not by a passive look-up |
| `scan_run_log_hosts` | a run's log names the asset's host inside the run's targets |
| `asset_repositories`, `repository_branches`, `ci_runs` | a code scan of the repository reported |
| `findings` | a scanner saw a finding on it |

Passive look-ups are not scans. A finding a person wrote (pentest, bug bounty,
manual entry and the like) is not a scan either, and it does not move the time:
the last-scan time must not tell somebody who may not read those findings that a
person worked on the asset.

## In the API

- `last_scan` on an asset (inventory list, asset, members of an asset group):
  `{"at": "<time>"}`, `{"at": null}` when no scan reached it, and absent when it
  could not be read. It is read in one query per page, for assets the caller
  already passed the data scope for.
- `never_scanned` on an asset group and a business unit: how many of the assets
  **the caller may see** in it were never scanned. Sent only where the risk
  score is 0, since only there does it change what the score means.
- `scanned` on the exposure statistics: whether any scan or report reached the
  organization yet. Absent when it could not be read.

## In the console

`features/shared/lib/risk-scan.ts` turns these into one state, and
`RiskScoreBadge` requires it, so no caller can show a 0 without saying what is
behind it:

| State | Shown |
|---|---|
| Scanned, nothing open | "None found, {date}" |
| Never scanned | "Not scanned yet" |
| Group with some members never scanned | "{count} not scanned yet" |
| Open findings, score below 1 | "Under 1" |
| The answer could not be read | "None known" |
