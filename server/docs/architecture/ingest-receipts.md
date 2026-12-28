# Import and run receipts

Design: [RFC-122](../rfcs/RFC-122-ingest-receipts.md). Related:
[finding import](finding-import.md), [sensor results ingest](../rfcs/RFC-026-sensor-results-ingest.md),
[deduplication](deduplication.md), [dashboards](dashboards.md),
[authorization matrix](authorization-matrix.md) (data scope).

Every upload and every sensor run gets a receipt: what it did to the
organization's findings. The ingest service writes it; nothing else does.

## What is shipped

| Part | State |
|---|---|
| Receipts table, per-finding action log, coverage decisions, daily ingest fact (migration `003308_ingest_receipts`) | shipped |
| Writer in ingest (every report), in coverage decisions, and for uploads (one receipt per request) | shipped |
| Retention job (`ingest-receipt-retention`) | shipped |
| Receipts API (`GET /findings/imports`, `/{id}`, `/{id}/actions`, `GET /findings/{id}/imports`), `POST /findings/imports`, durable `Idempotency-Key` (migration `003325_idempotency_keys`) | shipped |
| Accept fast, apply async: CI results and committed imports stored sealed (`ingest_payloads`), answered 202, applied by the ingest worker; receipt status `queued`; `GET /findings/imports/{id}/result` and `GET /ci/runs/{id}/results/{report_id}`; the CI gate waits on the run's uploads (migration `003362_ingest_async_uploads`, RFC-122 §6a) | shipped |
| Fairness and limits: lanes (urgent KEV/critical, interactive, bulk), one processing job per scope key, per-organization running cap, parallel workers on their own pool, 429 + Retry-After past the queue limit, refusal when the depth cannot be read, dead after the last attempt's lease (migration `003378_ingest_lanes_scope`, RFC-122 §6b) | shipped |
| Queue hygiene: `ingest-queue-retention` (stored parts once unneeded, finished jobs and reports after 30 days); a quarantined report marked accepted only after it applied (migration `003381_quarantine_apply_claim`, RFC-122 §6c) | shipped |
| Dispositions: suppressed (with rule and policy version), out of scope, rejected and quarantined items on the receipt (`ingest_receipt_items`, `GET /findings/imports/{id}/items`); versioned policy snapshot that fails the ingest when it cannot load; automations of new findings through a durable `side_effects` job (migration `003384_ingest_dispositions`, RFC-122 §6d). `filtered` and `held` are reserved for ingest filters and the review gate | shipped |
| Items taken out before the finding processor: a finding the output-type binding held for review (`quarantined`, `held_for_review`; `rejected`, `quarantine_full` when the quarantine could not keep it) and a protocol v2 finding that names no asset of its segment (`rejected`, `unresolved_ref`) are on the item log too (`internal/app/ingest/receipt_items.go`). A refused finding never reaches the step that masks a report, so its secret values and e-mail addresses are masked before its item is built: the stored title and the item key hold the masked text, like every other item. Before, the item log named only what the processor itself skipped, so a run's held and refused findings left no item | shipped |
| Nightly load harness (`TestIngestLoad`, workflow `api-ingest-load.yml`): concurrent uploads, the urgent lane behind bulk work, one repository from many runs (RFC-122 §6e) | shipped |
| Full-coverage uploads (`coverage=full` with an explicit scope) | shipped |
| List filters `origin` (source group), `tool` and `since`, and the `totals` of every receipt the filter keeps: the figures the dashboard intake shows for the same filter ([dashboards](dashboards.md), "Exposure flow and intake") | shipped |
| Web: receipt and recent imports in the import dialog, "What this run did to findings" on the scan run page, "Last seen in" on the finding overview and the import history in the finding page rail (every upload or run that acted on the finding, with its action; hidden when the read is refused) (en, vi) | shipped |

## Which receipt

| Ingest | Receipt (`source_kind`, `source_ref`) |
|---|---|
| A file uploaded with `POST /findings/imports` | `upload`, the receipt's own id; every file of the request shares it |
| A sensor report bound to a command of a scan run | `scan_run`, the run id: all commands of all steps add to one receipt |
| A sensor report bound to a command outside a run | `command`, the command id |
| A CI run's upload | `ci_run`, the run id |
| A server-side ingest (connector sync, feed, certificate monitor) | `connector`, its run id (`Options.SourceRun`) or a hash of the report id |
| A sensor report without a command | `sensor`, a hash of the sensor id and the report id |
| Findings the inventory version matcher stores | `platform`, `version-match:<UTC day>` (one per organization and day) |

The repository resolves a command to its scan run inside the writing
transaction (`commands.scan_run_step_id` → `scan_run_steps.scan_run_id`); a
command of another tenant is refused.

A finding the version matcher builds and the store refuses is counted as
failed with the code `store_failed`, like an ingested one. It is held for
retry by the match it came from: the next reconcile of the organization (its
next software change, the daily sweep at the latest) builds it again and
stores it once the cause is gone. The API log names the CVE and the reason.

## How a receipt is written

`ingest.Service.Ingest` builds one delta per report at its end
(`internal/app/ingest/receipt.go`):

- `Created`: the ids the batch insert actually inserted;
- `Reopened`: the ids the auto-reopen moved back to open;
- `StillDetected`: the stored fingerprints the report sighted;
- `Closed`: the ids a source's own mitigation statement resolved, in enforce
  mode only;
- `Received` (what the producer sent), `Skipped` (not stored for a reason:
  scope, exclusion, invalid), `Failed` (storing failed), `Suppressed`,
  `Outcomes` (below), assets created and updated;
- errors as `{index, code}` with the code `store_failed`; the index is the finding's place in the report as it was sent, whatever left the report before it. They are in that order.

`IngestReceiptRepository.Record` applies it in one transaction:

1. upsert the receipt by `(tenant_id, source_kind, source_ref)` (the row
   lock serializes concurrent batches of one run);
2. insert the action rows in the order created, reopened, closed, still
   detected, `ON CONFLICT (receipt_id, finding_id) DO NOTHING`, matched to
   the tenant's findings only, at most 50,000 per receipt;
3. add to the counts the rows each list actually added (past the cap, the
   rest of the list, and `actions_truncated`);
4. add the same counts, with the assets created and updated, to the row of
   the report's tool and sender in `ingest_receipt_tools` (the sender: the
   sensor, the CI repository, the connector source name, `import`, or
   `platform`). The rows of a receipt sum to its counts, so a receipt of
   several tools (a scan run of several steps) is read per tool: the
   receipt's `tool_name` is only the first tool that reported. A delta with
   no sender (a coverage decision) joins the row of the sender that last
   reported the tool on the receipt;
5. for a coverage decision, replace the command's row in
   `ingest_receipt_coverage` and set `coverage = full` and
   `findings_untouched` to the sum over its commands;
6. upsert the day's `dash_ingest_day` row with the same counts.

A failed write is logged and counted in
`openctem_ingest_receipt_write_failures_total{origin}`. The ingest stands and its
output says so (`Output.ReceiptFailed`). A segment of a command's run is
retried instead (`IngestV2Segment`), because that run's receipt decides absence
(below), and re-ingesting a segment is idempotent.

## Sightings

In the same transaction, `Record` upserts the delta's sightings: who reported
each created, reopened, decided or still-detected finding (channel, the
tenant's sensor, sender, tool, scan), one row per finding and source. See
[finding-sightings.md](finding-sightings.md).
## Released reports are received once

A report held in the results quarantine counts its findings as received with
the `quarantined` outcome. When it is released later, the release counts the
same findings again as received with their real outcomes. To keep one report
at one count, `Record` (`releaseQuarantined`) moves `Delta.ReleasedFindings`
out of the receipt's `quarantined` outcome and out of `findings_received`,
on the sender rows and the receipt, in the release's own transaction, and takes
the same amount off the `dash_ingest_day.received` of the day the hold was
recorded. It takes at most what the receipt holds as quarantined, so a release
that finds no hold changes nothing. A window with both the hold and the release
therefore counts the report once in the intake totals, the funnel and the
receipt list, and each receipt still reconciles. Receipts written before this
change keep the old double count (the hold and the release both counted); they
age out of the 13-month fact window and are not rewritten.

## Outcomes: every received finding is accounted for

`findings_received` counts what the producer sent, before any filter: the
protocol v2 pre-check, the tool's output contract, the info-match routing and
the split of a finding naming several CVEs. `outcomes` (jsonb, migration
`receipt_outcomes`, on `ingest_receipts` and `ingest_receipt_tools`) counts
where a received finding went when it is none of the action counts:

| Outcome | Meaning |
|---|---|
| `merged` | a repeat of a finding the same report named, or one an earlier report of the receipt already acted on (another segment, another task of the run): one observation |
| `exposure` | a template scanner's info match, stored as an exposure or an asset fact ([when it cannot be stored](exposure-taxonomy.md#when-a-match-cannot-be-stored) it stays a finding and counts there) |
| `source_mitigated` | the source said it is mitigated: it resolves a finding instead of sighting one |
| `source_fixed_not_allowed` | the source said it is fixed and may not close findings: no sighting, and the statement closes nothing. A complete scan treats the finding as one it did not report |
| `unresolved_ref` | it named no asset of its segment (refused before ingest) |
| `out_of_contract` | held for review with its asset by the tool's output contract |
| `reserved_tool` | refused: the report claimed the platform matcher's tool name |
| `compliance_passed` | a compliance check that passed: no finding, it may resolve the failure of the same check |
| `quarantined` | the report came without a command and waits in the results quarantine. The hold and the release are one receipt (both name the quarantine item's report id); the release takes the findings off `quarantined` and off `findings_received` and counts them again with their real outcomes, so the report is received once (see Released reports below) |
| `split` | the extra findings a finding naming several CVEs became (adds to received) |
| `source_retired` | the report came from a source the organization stopped using ([source retirement](source-retirement.md)); nothing of it is applied |

Two codes are notes on findings that are stored and counted above. They are no
part of the sum:

| Note | Meaning |
|---|---|
| `address_shortened` | stored with the first 16 KB of its address ([Long values](deduplication.md#long-values)) |
| `value_shortened` | another value was longer than its column (rule id, correlation id, resource name, link); the complete one is in the source data, up to 4,096 characters |
| `complete_value_not_kept` | findings of the two above whose complete value was too long to keep |

Every other path a received finding takes lands in a count:

| Path | Count |
|---|---|
| new finding | `findings_created` |
| finding that existed, reported again (unchanged or enriched) | `findings_updated` ("still detected", "seen again") |
| closed finding seen again | `findings_reopened` |
| new finding an approved rule closed on arrival | `findings_suppressed` |
| scope exclusion, outside the uploader's scope, over the binding cap, no target asset | `skipped` (with a receipt item) |
| the store or the fingerprint check failed | `findings_failed` (error `store_failed`); never also still detected |
| an upload's records the parser skipped (below the minimum severity) and bundle files it did not read | `skipped`, and added to `findings_received` by `FinishUpload` |

`ingestreceipt.Unaccounted` computes what no count and no outcome explains
(0 on a reconciled receipt). The receipt view shows it for receipts written
before every outcome was counted, and the dashboard intake returns it per
window (`noise.unaccounted`).

A receipt and each of its tool rows reconcile:
`received + split = created + still detected + reopened + suppressed + failed + skipped + the other outcomes`
(tests `TestReceiptOutcomes_EveryFindingReconciles` for a scan run, and
`TestReceiptReconcile_*` for an upload, a connector sync seen again, and a
failed store). The repository adds
`merged` for the findings an earlier delta already recorded, inside the
writing transaction; an unknown outcome code is refused. The receipts API
returns `outcomes` on every receipt; the run page lists them under "Where the
other findings went". They are counts only, like `received`.

## The run's findings figure

`scan_runs.total_findings` is the number of findings the run's receipt holds
(created, still detected and reopened). `IngestReceiptRepository.Record`
raises it in the same transaction as each report of a run, and `UpdateStats`
and the run save never lower it below the receipt, so a running run shows its
findings live. The sensor's `findings_count` on a command result is 0 for
tools that report through ingest and is only a floor. The run page refreshes
the receipt while the run is running and shows `untouched` as counted when the
run finishes.

## Absence

A covered run closes the open findings of its scope that it did not report.
"Did not report" is decided from the run's receipt
(`internal/infra/postgres/finding_absence_receipt.go`): a finding counts as seen
when it has an action row on the receipt (`created`, `still_detected`,
`reopened` or `closed`). The writer records every finding the report named,
before and whatever the outcome of the finding writes.

`findings.scan_id` is not used as proof of absence. It names the report that
wrote the finding last. A concurrent run of the same tool and profile
overwrites it with its own report id, and a sighting write that lost a
deadlock leaves the previous one. Either made a finding the run did report look
unreported, and the run closed it. A finding whose `scan_id` is one of the
run's reports still counts as seen. The like-for-like guards are unchanged:
same tool, same scan profile, a clean command, the blinding guard.

A run that did not cover every target closes nothing either, whatever its
reports' `coverage_type` says. The evaluation ends with the reason
`uncovered_targets` when the command result lists or counts coverage gaps
(hosts the sensor gave up or that blocked it), unreached targets or targets
its local policy refused (`resultLeftTargetsUncovered`,
`internal/app/ingest/coverage_autoresolve.go`). Such a host can still count as
touched (an asset record, some findings), so a finding the run did not repeat
there proves nothing. A metadata block that does not parse is not trusted.

A receipt that cannot prove absence closes nothing. The evaluation ends with the
reason `receipt_incomplete` (`ingestreport.ErrReceiptIncomplete`) when:

- the run has no receipt in the tenant (none was written, or the command
  belongs to another tenant);
- the receipt passed its action cap (`actions_truncated`), so it no longer
  lists everything the run reported.

`CoverageStaleFindings`, `RepoCoverageStaleFindings`, the secret variants and
`CoverageUntouched` read the receipt of the query's `CommandID`, which is the
scan run's receipt for a command of a run. Tested by
`tests/integration/absence_receipt_test.go`: a concurrent run overwriting
`scan_id`, a lost sighting, and 8 concurrent runs of one profile, none of which
closes what it reported. Also by
`internal/infra/postgres/finding_coverage_autoresolve_db_test.go`
(`TestCoverageAbsence_ReceiptDecides`): no receipt, another tenant's receipt, a
truncated receipt.

## Coverage decisions

`EvaluateCommandCoverage` and the repository variant record a delta when the
run was eligible (a covered scan of an explicit scope): the findings it
closed (none in dry-run mode or when the blinding guard held it) and the open
findings of the covered scope (the tool, the covered assets) that none of the
run's reports named and that are still open (`CoverageUntouched`). The note
is `resolved`, `held` or `dry_run`. An ineligible run records nothing: it
proved no coverage, so its receipt stays `partial` with `untouched` null.

## Uploads

`findingimport.Service.BeginUpload` creates the receipt (status
`processing`) at the first file part, before anything is written; without it
the request fails. Every file is ingested with `Options.Receipt` set to it
and with the receipt id as report id (so `findings.scan_id`). The assets each
file wrote are stamped with it (`assets.import_id`). `FinishUpload` adds the
file-level counts (components, VEX statements, what the parsers skipped, the
files that failed as `file_<kind>`), sets the format (`mixed` for several),
and the status (`failed` when no file was imported). By default an upload
has partial coverage and closes nothing.

### Full-coverage uploads

`?coverage=full&asset_id=<id>` (1 to 100 `asset_id` values) declares the
upload a complete scan of those assets by the tool of each of its files.
It is a bulk close, so it is gated like `POST /findings/bulk/status` closing
findings: the route asks for step-up when `coverage=full`
(`requireStepUpWhenImportCloses`), and the handler for `findings:status` and
`findings:bulk_update` (403). `min_severity` is refused with it (400): a
finding dropped below the threshold would read as fixed.
`findingimport.Service.CheckCoverage` then refuses it before anything is read
unless every asset is an asset of the organization visible to the uploader
(400, one answer for a missing and a hidden asset): inside their data scope,
and not a private program asset hidden from them, which an unrestricted
member may write to but not see. When the request has read every part,
`FinishUpload` (`closeUncovered`, `internal/app/findingimport/coverage.go`):

- refuses to close anything (`coverage_note = incomplete`, coverage stays
  `partial`) when a file failed, a finding could not be stored, the parser
  skipped a record, a file named no tool, a file's receipt write failed, or the
  request was cut short; also when the receipt passed its action cap and no
  longer lists everything the upload reported (`AbsenceReceiptByID`);
- checks the declaration again (`scope_changed`, nothing closed, when an
  asset left the uploader's scope or the organization while the upload ran);
- refuses to close anything (`coverage_note = needs_verify`, coverage stays
  `partial`, the file is still imported) when the uploader lacks
  `findings:verify`, as closing a finding as fixed is a verification;
- per tool: candidates are the open findings on the declared assets last
  seen by that tool, not a branch occurrence, not from a human source (pentest,
  manual, bug bounty, red team), not a leaked secret, and not reported by
  this upload: no action row on the upload's receipt (the same rule as a
  covered scan, see "Absence"), not critical, not in the known-exploited list,
  and whose latest sighting (newest action row) came from an upload, so a
  finding a platform sensor saw last stays open. A concurrent upload of the same tool
  overwrites `scan_id`, so `scan_id` alone does not prove absence;
- the blinding guard holds a mass close (`held`, nothing closed; the findings are
  proposed in Ready to close unless the organization's closing mode is `off`);
- the organization's closing mode decides each finding (see "Closing mode" in
  [finding-verification-plan.md](finding-verification-plan.md)): `off` keeps it and
  proposes nothing, `review` records a Ready to close proposal (method `covered_scan`;
  the receipt note is `proposed` when nothing closed), `auto` closes it, except a
  critical one that waits unless the owner opted in;
- otherwise closes them (`resolved`, verification `covered_scan`, timeline
  "An upload that declared full coverage ... no longer reported it"),
  records them as `closed` actions, and stores what is left open in the
  scope as `untouched`.

## Reading receipts

| Route | Gate | Who sees what |
|---|---|---|
| `GET /api/v1/findings/imports` | `findings:read` | organization view (unrestricted data scope, or `dashboards:org:view`): every receipt; anyone else: only their own uploads. Filters `source_kind`, `source_ref`, `origin` (sensor, import, connector, ci), `tool` (`unknown`: none named), `since` (RFC 3339, activity at or after); `totals` sum every receipt the filter keeps; unknown or malformed parameter 400 `INVALID_FILTER`; `per_page` ≤ 100 |
| `GET /api/v1/findings/imports/{id}` | `findings:read` | as the list (else 404); `by_severity` counts the actions per action and severity over findings in the caller's scope |
| `GET /api/v1/findings/imports/{id}/actions` | `findings:read` | as the list; rows only for findings in the caller's data scope and pentest visibility; filter `action` |
| `GET /api/v1/findings/{id}/imports` | `findings:read` | the finding must be in scope (404); the newest 20 receipts that acted on it: id, kind, ref, tool, action, time (no counts) |

A non-organization caller is any member whose data scope is restricted, and
also a full-data member who has hidden private-program assets: the stored
counts may include findings they cannot see. Handler:
`internal/infra/http/handler/ingest_receipt_handler.go`.

## Daily fact

`dash_ingest_day(tenant_id, day, source_kind, tool)` with `source_kind` one of
`import` (uploads), `sensor` (scan runs, commands, sensor reports), `ci`,
`connector`. Organization-wide figures; a widget applies the dashboard's
organization-view rule.

## Retention

The `ingest-receipt-retention` controller runs hourly on one replica (it
also deletes expired `idempotency_keys`):
action rows older than 90 days, run receipts not updated for 400 days (their
action and coverage rows go with them), facts older than 400 days, in
batches of 5,000 and at most 100,000 rows of each kind per pass. Upload
receipts are kept.

## Web

`web/src/features/findings/components/receipt-summary.tsx` (one component
set, token classes only):

- `ReceiptSummary`: the seven counts (untouched shows "—" under partial
  coverage) and a line saying whether the coverage could close anything,
  that a close was held, or that the action list was truncated;
- `RecentImports`: the latest five upload receipts, at the bottom of the
  import dialog before a file is chosen;
- `RunReceiptSection`: the scan run's receipt in the run sheet; nothing when
  the API returns none (a member without the organization view);
- `FindingLastSeenIn`: the newest receipt that acted on the finding, linked
  to the run page for a scan run;
- `ReceiptHistory` (Findings > Imports, `/findings/imports`): one row per
  receipt that says in words what it changed ("12 new, 3 resolved, 1
  reopened"; "No change, 40 still detected"; "No findings"). A status shows
  only when it needs a look: failed, queued, processing, or "Partly stored"
  (a completed receipt with failed findings or problems). The runs of one
  tool and source kind on the page that received and changed no finding
  (asset discovery such as subfinder) fold into one row ("15 runs, no
  findings, 40 assets found") whose sheet lists every run, each opening its
  own receipt, and links to the asset changes over those runs. The seven
  counts stay in the sheet, in the totals under the list and under Display >
  Columns (`web/src/features/findings/lib/import-rows.ts`).

Data comes from `web/src/features/findings/api/receipts-api.ts` (SWR, keyed
only inside an organization). Text is in the `findings.receipts.*` keys (en
and vi).

## Key files

- `server/migrations/003308_ingest_receipts.up.sql`
- `server/pkg/domain/ingestreceipt/receipt.go`
- `server/internal/infra/postgres/ingest_receipt_repository.go`
- `server/internal/infra/postgres/finding_absence_receipt.go`
- `server/internal/app/ingest/receipt.go`, `coverage_autoresolve.go`
- `server/internal/app/findingimport/service.go`
- `server/internal/infra/controller/ingest_receipt_retention.go`
- `server/internal/infra/http/handler/ingest_receipt_handler.go`, `finding_import_idempotency.go`
- `server/internal/infra/postgres/ingest_receipt_read.go`, `idempotency_key_repository.go`

## Tests

- `internal/infra/postgres/ingest_receipt_repository_db_test.go`: one receipt
  per run with no double counting, the action log and the fact; tenant
  isolation (ids and fingerprints of another tenant, another tenant's
  command); command to scan run; a coverage decision evaluated twice; the cap;
  upload start and finish; retention.
- `internal/infra/http/routes/finding_import_receipt_db_test.go`: a partial
  re-upload closes nothing and counts still detected.
- `tests/integration/ingest_receipt_run_test.go`: a clean covered sensor run
  records still detected, closed and untouched.
- `internal/infra/http/routes/ingest_receipt_read_db_test.go`: organization
  view against restricted member, own uploads only, 404 for others' and
  another tenant's receipts, scoped actions and severity counts, a finding's
  receipts in scope only; unknown parameter 400, `per_page` capped.
- `internal/infra/http/routes/finding_import_idempotency_db_test.go`: replay
  with another boundary and file name (same receipt, nothing imported),
  reuse 422, another member's key independent, store down 503 with nothing
  imported.
- `internal/infra/postgres/idempotency_key_repository_db_test.go`: claim,
  pending, done, takeover of an expired key, a lost claim cannot finish or
  release, purge.
- `internal/infra/http/routes/finding_import_coverage_db_test.go`: refusals
  (no `findings:status`, no `findings:bulk_update`, `min_severity`, more than
  100 `asset_id` values, unknown asset, no scope, scope without full, asset
  outside the uploader's scope, a private program asset hidden from an
  administrator) close nothing; a full-coverage subset upload (one asset
  named twice) closes the finding it left out, with `closed 1`, `untouched 0`.
- `internal/infra/http/routes/finding_import_stepup_test.go`: step-up for
  `coverage=full`, and for a person with `findings:verify` (a file can carry its own coverage).
- `internal/app/findingimport/coverage_test.go`: a failed file, a finding not
  stored, a skipped record, a file naming no tool, the blinding guard, a
  request cut short and a scope that changed close nothing.
- `internal/app/ingest/receipt_test.go`: source mapping, delta contents,
  coverage decisions (enforce, dry run, ineligible).
