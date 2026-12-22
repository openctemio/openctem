# Asset selection: choose assets by a rule

Spec: [scan-asset-selection.md](../specs/scan-asset-selection.md). A rule chooses assets by tag, type and other
inventory fields. It is stored as written and resolved again each time it is used, so the result follows the
inventory. Shipped: the rule, its resolution and the preview. Scans that hold a rule are planned (the spec).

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
| `POST /assets/selection/preview` (`assets:read`) | the caller, in their data scope | `matched_capped` |
| `Service.ResolveAs` | a stored person, with the roles and data scope they hold now, whoever makes the request | `SELECTION_TOO_LARGE`, no assets returned |

`ResolveAs` fails closed: a person who is no longer an active member, no person, or a data scope that does not
resolve is an error. A rule authorizes nothing: archived assets are counted and left out, and every other match,
excluded ones included, goes to the caller's own gate, which decides and says why.

## Preview

Counts of the matches, of those out of scope (archived, excluded or not the organization's own) and of those without a
scope entry, and the first 20 by name that are not out of scope. An internal asset is neither. `over_limit` says more
than 10,000 would remain. The counts are advice. They give the inventory's scope status, but read each scope entry
once instead of once per asset (`buildSelectionCountsSQL`); a test compares the two answers.

## Key files

| Area | Files |
|---|---|
| Rule | `pkg/domain/assetselection/selection.go` |
| Service | `internal/app/assetselection/service.go`; `datascope.StoredListActor` |
| Reads | `internal/infra/postgres/asset_selection.go` |
| API | `internal/infra/http/handler/asset_selection_handler.go` |
