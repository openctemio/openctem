# Asset selection: choose assets by a rule

Spec: [scan-asset-selection.md](../specs/scan-asset-selection.md). A rule chooses assets by tag, type and other
inventory fields. It is stored as written and resolved again each time it is used, so the result follows the
inventory. A scan holds one (`scans.asset_selection`), next to its direct targets and groups. In the
console it is "By tag or filter" on the Targets step.

## The rule

```json
{ "v": 1, "filter": { "all": [
  { "field": "tag", "op": "in", "value": ["env:prod"] },
  { "field": "tag", "op": "not_in", "value": ["decommissioned"] } ] } }
```

- `filter` is the filter of `POST /assets/search` ([list-query-contract.md](list-query-contract.md)): the same fields,
  operators, limits and SQL, so the inventory page and a rule agree. `q`, `sort` and `page` are refused.
- Each **purpose** allows its own fields (`purposeFields`). `scan`: `tag`, `tag_all`, `type`, `name`, `criticality`,
  `exposure`, `environment`, `internet_facing`, `crown_jewel`, `business_unit`, `owner`, `technology`, `provider`,
  `domain`, `ip`. Fields a scan itself changes are left out.
- A rule has at least one condition and is at most 32 KB, as sent and as stored. A refusal is `400 INVALID_FILTER`; it
  names the place and never repeats a value.
- A business unit or owner the rule names must exist in the organization. Otherwise the rule is refused, never read
  without that condition: "not in unit X" would match everything once X is deleted. An id of another organization
  gets the same answer as an unknown one.

## Who it is resolved as

| Use | Resolved as | Over 20,000 matches |
|---|---|---|
| `POST /assets/selection/preview` (`assets:read`, heavy-read limiter) | the caller, in their data scope | `matched_capped` |
| Saving a scan (`Service.ResolveAs`) | the scan's owner; for a clone or an import the person who makes it | `SELECTION_TOO_LARGE`, not saved |
| A run (`Service.ResolveAs`) | the scan's owner, a stored person, with the roles and data scope they hold now, whoever makes the request | `SELECTION_TOO_LARGE`, no assets returned |

`ResolveAs` fails closed. The person must be an active member with an active account, before the end of their
membership, and hold a role with `assets:read`; otherwise it answers `SELECTION_OWNER_NO_ACCESS` and returns no
asset. No person, or a data scope that does not resolve, is an error too. The check is part of
`datascope.StoredListActor`, so no user of it can leave it out. A rule authorizes nothing: archived assets are counted and left out, and every other match,
excluded ones included, goes to the caller's own gate, which decides and says why.

## Preview

Counts of the matches, of those out of scope (archived, excluded or not the organization's own) and of those without a
scope entry, and the first 20 by name that are not out of scope. An internal asset is neither. `over_limit` says more
than 10,000 would remain. The counts are advice. They give the inventory's scope status, but read each scope entry
once instead of once per asset (`buildSelectionCountsSQL`); a test compares the two answers.

## On a scan

`asset_selection` on `POST /scans` and `PUT /scans/{id}` (omitted: unchanged; `null`: removed). It is also on
`GET /scans/{id}`, in the export and import, copied by a clone, and accepted by `POST /scans/workflow-preview` and
`POST /scans/approval-preview`. A scan needs a target, a group or a rule.

- **Who.** `scans:write` and `assets:read`. The scan needs an owner, also without a schedule (`SCAN_OWNER_REQUIRED`).
  Once it has a rule, only the owner or someone who sees the whole organization edits it (`403
  SELECTION_EDIT_REFUSED`), and the same goes for giving a rule to someone else's scan: the rule runs with the owner's
  data scope. Anyone who may write scans can clone it; the copy runs with theirs.
- **Names in the rule.** The values of `name`, `domain` and `ip` conditions can name one asset. For a reader with a limited
  data scope who does not own the scan they are left out like typed targets, and the condition says so with
  `value_hidden` ([scan-run-names.md](scan-run-names.md)). Such a rule is a view: sent back, it is refused. A scan with a
  value left out cannot be cloned by that reader (`403 SCAN_CLONE_NAMES_HIDDEN`).
- **The answer** of a create, update, clone and import has `asset_selection_matched`: the matches now, archived ones
  included, as in the preview. A rule sent back unchanged with another edit is not refused for what became of it since.
- **A run** resolves the rule once, before the approval rules read the scan, and every later step uses that list
  (`withSelection`). The matches are sent by asset id through the target gate, like group members, and are kept off shared
  sensors like them. A person who starts the run with less access than the owner sends less and learns only the number.
- **Refusals** of a run: `SELECTION_NO_MATCH` (no match and no other target), `SELECTION_TOO_LARGE`,
  `SELECTION_INVALID` (the rule cannot be read, or a record it names is gone), `SELECTION_OWNER_NO_ACCESS`,
  `SCAN_HAS_NO_OWNER`, `SCAN_OWNER_INACTIVE`. None of them scans a part.
- **Matched nothing since.** `asset_selection_empty_since` on the list and the detail is the start of the first run in the
  unbroken row of runs without a match. A run with a match, or another rule, clears it. Nobody is alerted.
- **The run** (`GET /scan-runs/{id}`, `selection`) keeps the rule as it was, who it was resolved as, the numbers matched,
  archived and withheld, and a hash of the matched asset ids. No asset is named and a sensor never gets it.
- **Audit.** Creating and editing record the rule before and after. Every run, refused ones included, records the rule, the
  owner, the numbers matched, left out and sent, and the hash.
- **Approval** ([scan-approval.md](scan-approval.md)) covers the rule and its owner. **Tags** the rule reads are governed
  ([asset-schema.md](asset-schema.md#governing-tags)).
- **Going back to an older version** drops the rules. The down migration writes a lost rule into the scan's description; a scan
  that had only a rule stays, and its runs are refused with `NO_TARGETS` and a text that says so.

## In the console

`AssetSelectionEditor` (`web/src/features/assets/components/selection`) writes a rule: conditions that must all hold, and
exceptions. It is shared: a form that takes a rule gives it the document and gets the next one. It knows one shape,
`all` of conditions and negated conditions, one per field. A rule of another shape, written through the API, is shown as
such and kept until the person starts over. The number of matches comes from the preview, half a second after the last
change. A new scan of more than 500 matches asks once before it starts or is scheduled.

## Key files

| Area | Files |
|---|---|
| Rule | `pkg/domain/assetselection/selection.go`, read with `assetlist.ParseSelection` |
| Service | `internal/app/assetselection/service.go`; `datascope.StoredListActor` |
| On a scan | `internal/app/scan/asset_selection.go` (runs), `asset_selection_edit.go` (saving) |
| Editor | `web/src/features/assets/lib/asset-selection.ts`, `web/src/features/assets/components/selection/` |
| Governed tags | `taggov.ScanSelectionSource` |
| Reads | `internal/infra/postgres/asset_selection.go`, `ScanRepository.ListSelections` |
| API | `internal/infra/http/handler/asset_selection_handler.go` |
