# Ingest says what happened to every asset

- Status: Building
- Design: none

The limit part (R4 to R7) ships first, then the counts, then the list by name.

## Problem

A receipt explains every finding, but for assets it shows only created and updated. And at the asset limit one new
asset refuses the whole batch, so the known assets in it are not updated either and slowly look stale.

| Today | Evidence (before this work, in `server/`) |
|---|---|
| The receipt records assets created, updated, and addresses kept on a name; nothing about the rest | `internal/app/ingest/receipt.go:135-152` |
| Seven ways to leave an asset out; four have a counter, none reach the receipt | table below |
| The limit check refuses the batch | `internal/infra/postgres/asset_repository.go:1905`, `:1954-1982` |
| Findings already do it right: known ones pass, new ones up to the room left | `internal/infra/postgres/finding_repository.go:580-637` |
| Derived domains and addresses refused by the limit only leave a log line | `internal/app/ingest/processor_assets.go:1143-1153`, `:1436-1443` |
| When the limit cannot be read, new assets are refused for good, not retried | `internal/app/entitlement/service.go:344-352` |

Protocol v2 already names a reason per asset (`internal/app/ingest/v2.go:236-250`). We reuse it.

| Reason code | Meaning | Where |
|---|---|---|
| `excluded` | matches a scope exclusion | `exclusions.go:62` |
| `held_for_review` | type the tool should not report, waits in quarantine | `output_binding.go` |
| `quarantine_full` | same, but could not be kept | `output_binding.go` |
| `over_cap` | too many assets outside the job's targets | `job_bound.go:239` |
| `outside_uploader_scope` | outside the uploader's data scope | `binding.go:429` |
| `invalid` | no usable name, or a junk host name | `junk_hostnames.go:91`, `processor_assets.go:408` |
| `store_failed` | the database refused the row or the batch | `processor_assets.go:219` |
| `over_limit` | new asset over the organization's limit | new |
| `web_surface` | a URL, kept under its web origin | `planEndpoints` |
| `source_retired` | the organization stopped using the source | `service.go:603` |
| `quarantined` | the whole report waits for a person | quarantine |

## Requirements

- **R1** Each receipt stores how many assets the producer sent, how many were stored, and a count per reason for the rest.
- **R2** `received = stored + sum of the reasons`, always. An asset with no known reason counts as `store_failed`, so
  nothing is silent. Two report assets that land on one asset are both "stored".
- **R3** Assets the platform derives itself (parent domains, resolved addresses) are not "received". When the limit
  refuses them they are counted apart as `derived_over_limit`.
- **R4** At the limit, known assets are always updated. New ones are taken in report order up to the room left; the rest
  are `over_limit`. Room is shared by the whole report: reported assets first, derived ones after.
- **R5** The findings of a refused asset are not stored and carry the same reason on the receipt.
- **R6** If the limit cannot be read, the report is retried like any database blip. It never passes the limit.
- **R7** A run with refused or held assets never counts as complete, so it closes nothing and marks nothing as gone.
- **R8** The receipt shows "N assets not added" with the reasons in plain words. For the limit it says that known assets
  were still updated, and links to the page that shows the limit. Same text in uploads, scan runs and CI.
- **R9** Each refused asset is listed by name, type and reason (second PR), within the receipt's existing row cap.
- **R10** Old receipts have no asset figures; they show nothing, never zero.

## Scenarios

| # | Given | When | Then |
|---|---|---|---|
| S1 | room for 1 | report with 1 known, 2 new | known updated, first new stored, second `over_limit`; 3 = 2 + 1 |
| S2 | no room | report with only known assets | all updated, no refusal |
| S3 | already over the limit (it was lowered) | 1 known, 1 new | known updated, new refused |
| S4 | limit cannot be read | any report with a new asset | retried; nothing of it stored twice |
| S5 | findings on the refused asset | S1 | not stored, reason `over_limit`; findings on the others stored |
| S6 | room for 1 | name plus 2 resolved addresses | name stored, `derived_over_limit` = 2 |
| S7 | one asset per reason in the table | one report | each counted once, sum holds |
| S8 | two reports of one run | both | the receipt adds up both |
| S9 | S1 as a complete scan | run ends | no finding closed, no asset marked gone |
| S15 | S1, then a complete run after the limit was raised, and one while still at the limit | both end | the assets refused before are never marked gone; known ones stay seen |
| S10 | held report released later | release | moves out of `quarantined`, sum still holds |
| S11 | restricted member | opens another person's receipt | not found, as today |
| S12 | member with a data scope | reads the list of refused assets | sees none of them unless unrestricted |
| S13 | two organizations | A is at its limit | B's report is not affected |
| S14 | unlimited organization | any report | no usage count query (as today) |

## Threats, permissions, isolation

- Refusing part of a batch must not open the limit: the check stays at the insert, per organization.
  Two reports at the same time can overshoot by their size in flight; that is accepted today and documented.
- A refused name is report text: cut to 200 characters, never logged raw, shown as text only.
- An uploader with a data scope must not learn that a hidden asset exists: `outside_uploader_scope` stays one count for
  "exists but hidden" and "would be new", and its names are listed to unrestricted callers only.
- No new permission. Same visibility as the receipt.

## Data

One additive migration: `ingest_receipts` and `ingest_receipt_tools` get `assets_received`, `assets_stored` (nullable) and
`asset_outcomes jsonb`. No backfill, no rewrite. Second PR: `ingest_receipt_items.subject` (`finding` by default, `asset`),
so asset rows never mix with the finding counts per disposition.

## API

`assets` in the receipt gains `received`, `stored`, `outcomes`, `derived_over_limit`. Additive. The v2 status gets the item
code `over_limit`; an older sensor shows it as a rejected item.

## Tests

Repository (S1 to S3, S13, S14 on Postgres, with rename and duplicate names), ingest through the real service (S4 to S10), receipt
handler (S11, S12), a property test for R2 over mixed reports, web test for the text and for old receipts. The sentence
"refused whole" in `docs/architecture/limits.md` changes with it.

## Order

1. Limit splits the batch (R4 to R7) with reasons in the v2 status. 2. Counts on the receipt and in the UI (R1 to R3, R8,
R10). 3. List of refused assets (R9).

## Requirement to test

| Requirement | Test |
|---|---|
| R4 | `TestIngest_AssetLimitRefusesOnlyTheNewOnesOverIt`, `TestIngest_AssetLimitCountsDerivedAddresses`, the assets case of `limits_check_db_test.go` |
| R5 | `TestIngest_AssetLimitRefusesOnlyTheNewOnesOverIt` |
| R6 | `TestIngest_UnreadableAssetLimitIsRetried` |
| R7 | `TestIngest_AssetLimitMarksNothingGone` |
| R1 to R3, R8 to R10 | with their pull requests |
