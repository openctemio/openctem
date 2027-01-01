# Held findings

A finding matched while its target was throttling or blocking the scan may be the target's limit page, not the
application. It is **held**: kept with its evidence and listed, but out of risk scores, SLA escalation,
notifications and tickets until it is checked. Design: [RFC-158](../rfcs/RFC-158-held-findings.md).

## State

`findings.verification_state` is one of:

| state | meaning |
|---|---|
| `unchecked` | no check either way (default; every finding written before the state existed) |
| `held` | matched while the target throttled or blocked the scan; see `hold_reasons` |
| `verified` | a check reproduced the match on a clean answer (planned: automatic re-checks) |
| `not_reproduced` | checks did not reproduce it; kept, never an automatic false positive (planned) |

`findings.hold_reasons` holds the codes behind a hold, from a fixed set (database CHECK): `edge_block_page`,
`throttled_response`, `soft_404`, `target_throttled`, `timing_based`, `oob_weak`, `refused_response`. `target_throttled` comes from
a throttled run (below); `edge_block_page`, `throttled_response` and `timing_based` from the match screen at
ingest; any reason the producer's own screen sent is kept.

The API returns `verification_state` and `hold_reasons` on a finding. The findings list and the query language
filter on `verification_state` (`?verification_state=held`); the partial index `idx_findings_tenant_held` serves
that filter.

## Coverage gaps

A scan command's result lists coverage gaps per host (`pkg/domain/scanrun/coverage_gaps.go`). The reasons
`throttled`, `blocked`, `edge_protected`, `rate_floor` and `catch_all` hold findings
(`vulnerability.HoldGapReasons`); `breaker_open`, `proxy_unavailable`, `slots_full` and `checks_unanswered` do not (the host did not answer, the
sensor's path failed, or the sensor's own per-host connection limit stayed full: nothing was matched on them).

## When a finding is held

`internal/app/ingest/held.go`, repository `internal/infra/postgres/finding_hold.go`:

- **At ingest of a command's report**, when the command's result is already in: right after the findings are
  written and before their created events, so a held finding is never announced.
- **When the command's coverage is evaluated** (`EvaluateCommandCoverage`), for reports that were ingested before
  the result arrived. Their new-finding event may already have been sent; the hold still removes them from scores,
  SLA escalation and tickets.

Only findings the command's reports sighted **first** (`first_detected_at` at or after the report was received)
on a gap host, still `unchecked`, are held. A finding that was there before keeps its state; a verified one is
never held. The update returns the rows it changed, so a second call holds nothing and announces nothing.

A held sighting of a finding that was not held changes nothing (`finding_verification_columns.go`).

## Held from the matched response

`internal/app/ingest/match_screen.go`, called when a reported finding is built (`buildFinding`), so a held
finding is written held and never announced. A scanner reports every match, and a check that decides on status
codes alone (for example HEAD answers 200 while GET answers 403 on a fixed path) matches an edge protection that
challenges or blocks the GET: the stored answer is the edge's page, not the application. Two inputs, both only
add a hold:

- **The producer's screen.** A sensor's CTIS verification hold
  (`extensions["io.openctem"].verification_hold`, ctis `Finding.VerificationHold`) adds its reasons. A hold
  outside the schema is ignored with a warning; the platform's screen still runs.
- **The platform's screen of the evidence.** Every HTTP answer in the finding's evidence is classified with the
  edge-protection signatures the sensors use (contract `edgeprotect`): a challenge or block page holds
  `edge_block_page`, a rate-limit page, a 429, a 503 or a `Retry-After` holds `throttled_response`; a check tagged
  `time-based`, `timing` or `time-delay` holds `timing_based`. It does not depend on the sensor's version, so a
  sensor without its own screen and a connector importing another scanner's results are screened alike.

A finding above informational whose **every** HTTP answer refused the request (401, 403, 429 or 503) is held
`refused_response`, whoever sent the refusal: a custom 403 page with no vendor's sign shows nothing about the
product the check names. One answer that was not refused keeps the finding unheld. The reason is not added to a
finding already held `edge_block_page` or `throttled_response`. Exempt are checks whose subject is the edge
(tags `waf`, `cdn`) and, when they name no CVE, checks whose subject is the refusal itself: the response headers
(`headers`, `security-headers`) or that a login or admin panel is there (`panel`, `login`).

Not screened: a finding reported by a person (CTIS channel `manual`: pentest, bug bounty, manual entry), and
the edge rules for a check whose subject is the edge itself (tags `waf`, `cdn`). Nothing is dropped and the
evidence is kept as received. A critical finding held this way sends the one `finding_held_critical` notice of
its command (reason `matched_response`).

An origin's own error page served through the edge is not an edge page and is not held by this screen: a check
that matches on status codes alone there needs a comparison with a random path of the same shape (`soft_404`,
sensor side).

## A blocked sighting does not reopen

A closed finding is reopened when a scan sees it again. A result whose own evidence the match screen holds with
`edge_block_page` or `throttled_response` is not such a sighting: the scanner read the edge's or the limiter's
answer, not the application's (`internal/app/ingest/blocked_sighting.go`).

- The finding keeps its status. The sighting is recorded like any other (last seen, scan, evidence).
- Its timeline gets one entry per report, reason `seen_behind_block_page` with the hold codes.
- A later clean sighting reopens it as usual. When one report names the finding several times, one clean result
  is enough.

`target_throttled` and `timing_based` do not change reopening.

## Stored findings

`internal/app/ingest/stored_screen.go`, run daily by the `stored-finding-screen` controller. The screen above runs
when a finding is built, so findings stored earlier are screened once from their stored evidence, organization by
organization in batches. A finding is held only when **every** stored HTTP answer of it is a refusal or an edge
block, challenge or rate-limit page (a retest with a clean answer keeps it). Only findings that are `new`,
`unchecked`, above informational, not reported by a person and never moved to confirmed, in progress or fix
applied are looked at. Findings of out-of-scope assets are left out until the asset is in scope again. Each hold writes a timeline row (`held_for_a_check`) in the same statement; a finding with
that row is never held by the sweep again, so running it twice, or releasing a finding, is safe. It sends no
notice.

## When a hold is released

A later run that sights a held finding again releases it (`unchecked`, `hold_reasons` empty):

- **When a later command's coverage is evaluated** (`releaseRunFindings`, repository `ReleaseRunFindings`). Every
  sighting path (new-finding insert, enrichment `EnrichBatchByFingerprints`, sighting-only
  `UpdateScanIDBatchByFingerprints`) writes the report into `scan_id`; the held findings whose `scan_id` is a
  report of the command, on an asset whose host the command's result does **not** name in a holding gap, are
  released. A result without gaps releases every such finding. Only holds whose every reason is `target_throttled`
  are released this way: a hold from the matched response itself stays until that response is checked.
- Nothing is released when the command did not complete, when its result says the run stopped, or when its gap
  list is missing, unreadable or cut (`coverage_gaps_total` above what it lists, or an entry with an unknown
  reason): a throttled host may be missing from it.
- **On the insert path's conflict**, a clean sighting releases a held finding
  (`findingVerificationConflictSQL`).

When two findings are merged, the one that remains is held only when neither of the two counted as open.

A released finding sends its created side effects then, once: notifications, automation rules and automatic
tickets (`announceReleased`, through the same side-effect queue as new findings; a finding decided, closed,
branch-only or already reported meanwhile sends none). The release re-enters it in risk inputs and SLA escalation
(the queries filter on the state), and the asset risk trigger queues its asset for a rescore.

## No automatic close

No platform rule closes, proposes to close or marks fixed a held finding (`autoCloseableSQL`): the match was
never shown to be there, so not finding it again shows nothing. A person can still close it.

## After a close

Closing a finding leaves the mark in place: a finding opened again was still never checked, so it is held again.
A closed finding waits for nothing, though, so everything that says "held" asks for held **and** open
(`Finding.HeldNow`, `vulnerability.HeldNowSQL`): the API answer, the export and the `verification_state` filter. A
finding closed while held reads `unchecked` there, which is true, and keeps its
`hold_reasons`, so what happened is not lost.

What decides whether a message or a ticket goes out (`IsHeld`: the automation ticket step, priority notices, work
e-mail) still reads the mark alone: a finding that was never announced stays silent after its close. The preview of
a ticket rule counts the same way, since that finding never got a ticket.

## What a held finding is kept out of

| area | where |
|---|---|
| asset risk inputs (severity counts), risk rollups and top contributors | `asset_repository.go`, `asset_risk_queue_repository.go` |
| business unit and asset group counts | `business_unit_repository.go`, `asset_group_repository.go` |
| dashboard open, overdue and executive counts; KEV critical counts | `dashboard_repository.go`, `finding_repository.go` |
| dashboard facts (every dashboard widget) and the stored day of the open trend | `dash_recompute_asset`, `risk_snapshot.go` |
| emerging-threat alerts | `threat_alert_repository.go` |
| SLA breach and at-risk escalation (the deadline is kept) | `internal/infra/controller/sla_escalation.go` |
| new-finding events: notifications, automation rules (every created-event path) | `internal/app/ingest` (`withoutHeld`) |
| priority-escalation notices | `internal/app/finding/priority_change_outbox_publisher.go` |
| automatic tickets: the Jira policy holds it (`below_threshold`, detail `held`) and releases it once checked; an automation `create_ticket` step is skipped (`finding_held`) | `pkg/domain/ticketpolicy`, `internal/app/automation/action_handlers.go` |

Each SQL path adds `vulnerability.NotHeldSQL(col)` next to the open-status predicate. A person can still open,
triage, assign or ticket a held finding by hand.

## Notice

At most one `finding_held_critical` notice per scan command that held at least one critical finding (default on
for new integrations), with the count of the first hold and the reason. A command's reports are held one by one
and its evaluation runs from both ends, so the notice is keyed on the command (`aggregate_type` `scan`,
`aggregate_id` the command) and written under a transaction-scoped advisory lock only when the command has none
yet (`OnceHeldNotice`). It is the only message a held critical finding sends until it is checked or released.

## Asset rescore

Holding and releasing change an asset's risk inputs, so the findings update trigger of the asset risk queue
(`trg_findings_asset_risk_update`) also watches `verification_state` (migration
`finding_verification_state_risk_trigger`).

## Live impact

- `finding_verification_state` adds two columns with constant defaults (a catalog change, no rewrite, no
  backfill) and two CHECKs NOT VALID (no scan): its ACCESS EXCLUSIVE lock lasts only for the catalog change.
- `finding_verification_state_index` builds the partial index concurrently.
- `finding_verification_state_validate` validates both CHECKs in a migration of its own (the runner applies one
  file per transaction, so validating in the ALTER's file would scan under the ALTER's lock): SHARE UPDATE
  EXCLUSIVE, reads and writes go on.
- `finding_verification_state_risk_trigger` recreates the asset risk trigger (short lock, no scan).

Measured on a synthetic dataset (one tenant with 1M findings, 1 % held): see the pull request that shipped it.

## Counts

A held finding stays in the findings list and in its totals. The list answer also carries `held_count`, how many of
the matching findings are held for a check, and the console shows it above the rows with a link to them; the MCP
`list_findings` tool reports the same figure in `meta.held_for_a_check`. The one difference is the asset list's
`has_findings` filter, which follows the asset's finding count: both leave held findings out.
