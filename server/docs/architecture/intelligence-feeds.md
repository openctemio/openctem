# Intelligence feeds: status model

The platform keeps three platform-wide feeds that every organization's prioritization reads: EPSS scores,
the CISA KEV catalog, and the signed vulnerability bundles. Each has one row in `threat_intel_sync_status`.
This page describes what the platform admin console and the organization routes report about them.

## Flow

Verified against `develop` (2026-11-05); unchanged since v0.19.1.

### Where KEV and EPSS come from

The platform makes no outbound call for them: they arrive only in the signed vulnerability release, fetched from the
feed origin or through a relay sensor. The controllers `kev-refresh` (hourly) and `threat-intel-refresh` (daily) fetch
nothing; they run the findings sweep below when it is due.

```mermaid
flowchart TD
  IM["intel.manifest.dsse.json (vulnfeed.Importer.syncIntel, after each corpus run)"] --> VI{"VerifyKeySet(pinned root, min version),<br/>VerifyIntelManifest(sequence = applied)"}
  VI -- no --> RB["RecordBundleRefused: bundle_error, feed failed with the refusal code"]
  VI -- yes --> BW{"BundleWanted: newerData(as_of, intel_as_of)<br/>KEV by time, EPSS by day"}
  BW -- no --> SEEN["RecordBundleSeen: bundle_fetched_at;<br/>success if the collector read the source within the stale limit,<br/>else failed (source_stale)"]
  BW -- yes --> PE["fetch entries, SHA-256 and size,<br/>ParseIntelKEV or ParseIntelEPSS"]
  PE --> AB{"ApplyBundleKEV or ApplyBundleEPSS:<br/>newer again, at least 90 % (bundleShrinkFloor),<br/>KEV prune guard 25 / 2 %"}
  AB -- no --> RB
  AB -- yes --> UP2["UpsertBatch, delivered_via bundle,<br/>afterBundle callback"]
  UP2 --> SW["controller.IntelSweeper.Run(feed, changed, synced)"]
```

### After a change: `IntelSweeper.Run`

```mermaid
sequenceDiagram
  autonumber
  participant SRC as Refresh controller or afterBundle
  participant SW as IntelSweeper (mutex per feed)
  participant SR as postgres.ScoringRepository
  participant KE as postgres.KEVEscalator
  participant EV as vulnevent.Emitter
  participant FQ as finding_priority_queue
  SRC->>SW: Run(feed, changed, synced)
  Note over SW: sweep when changed, when the last one failed, or when it is 24 h old
  SW->>SR: EnqueueIntelChanges
  SR->>FQ: assets of open findings whose EPSS crossed 0.01, 0.1, 0.5 or a threshold of the same tenant's active rules, or whose is_in_kev differs from kev_catalog
  alt feed epss and the enqueue succeeded
    SW->>SR: RefreshFindingEPSS, tenant by tenant, batches of 2000
  end
  alt feed kev
    SW->>KE: EscalateKEVFindings, set or clear findings.is_in_kev
  end
  alt synced
    SW->>EV: EmitKEV (kev_added) or EmitEPSS (epss_crossed, bands 0.1 and 0.5)
  end
```

- `finding-priority` (every 10 s) drains the queue and reclassifies the open findings of each asset
  (`reclassify.Reclassifier`); the exploitation floor carries KEV into the class
  ([priority-explainability.md](priority-explainability.md)). Severity is never rewritten.
- `EnqueueIntelChanges` and `RefreshFindingEPSS` join `findings` and `assets` on `tenant_id`; the rule
  thresholds are matched `th.tenant_id IS NULL OR th.tenant_id = f.tenant_id`, so one tenant's rules
  never queue another tenant's findings. `EscalateKEVFindings` covers
  every tenant, keyed on `cve_id` (a public fact, every tenant's matching findings change the same way).
- `EscalateKEVFindings` works tenant by tenant in transactions of at most 500 findings and one minute.
  Each locks its findings in the shared order ([deduplication.md](deduplication.md), "Concurrent
  uploads"), waits for a busy one, and runs again after a write conflict. A tenant that fails does not
  stop the others. The run ends with one log line: findings flagged and unflagged, and
  `findings_left_unmarked`.
- A failed enqueue keeps the stored EPSS values (the next run still sees the crossings). After any
  failed part the next run sweeps again, also when the feed did not change.

## What the server computes

`internal/app/feedstatus` turns a status row into one `View`:

| Field | Meaning |
|---|---|
| `state` | `up_to_date`, `waiting_for_publisher`, `stale`, `failing`, `refused`, `running`, `off` |
| `error_code`, `error_params` | the last failure, classified (below); the console translates it |
| `last_attempt_at`, `last_success_at`, `failing_since` | a failed attempt does not move the success time; `failing_since` is the start of an unbroken run of failures |
| `next_run_at` | last attempt plus the scheduler's own interval, never in the past |
| `catalog_records`, `records_changed` | size of the stored catalog, and what the last run wrote |
| `data_as_of` | EPSS: the score date; vulnfeed: when the applied bundle was created; KEV: the last successful check |
| `detail` (vulnfeed) | applied sequence, key set version, root key id, bundle age, and per-source freshness |

The success time, the failure start and the error code live in the row's `metadata` (no schema change).

### Monitoring a feed that stops

The success time above is also exported for alerting: `openctem_feed_last_success_timestamp_seconds{source}` and
`openctem_feed_failing{source}` (enabled feeds only, read from the status rows by the operator metrics collector, `internal/infra/opsmetrics`).
The `FeedStale` Prometheus rule fires when a feed's last success is older than its window (bundle 36 hours, KEV 12 hours, EPSS 72 hours: these track the import itself; the age of the data is the freshness watch's, below); see
[monitoring](../operations/monitoring.md#feedstale). The bundle import controller judges staleness by the last successful import, not by whether the
current run was clean, and returns an import failure so the controller error counter counts it. Shipped.

### Freshness: alarms in every mode and the all-user banner

The freshness watch (`internal/app/feedwatch`, controller `feed-freshness`, every 10 minutes, one replica) checks the
platform's vulnerability data whatever the delivery mode (direct or relay):

| Condition | When | Banner |
|---|---|---|
| `data_stale:<feed>` | the data a feed holds is older than its limit (below): the bundle by the applied bundle's creation time, KEV by the date the release carries (when the collector read it), EPSS by its last successful check; or a feed never loaded data 2 hours after the watch first ran | yes |
| `import_refused:<feed>` | the last import was refused (expired, bad signature, rollback, guard): at once, even while the data is still current | no |
| `import_failing:<feed>` | imports have failed for two runs (at least 30 minutes); at once for a server setting refused at start-up (`config_invalid`, or `blocked_address` with the setting named), which no later run can fix | no |
| `newest_record_old` | the newest published CVE in the corpus is older than 12 hours, or than the bundle limit when that is higher (about 280 CVEs are published a day) | yes |
| `volume_low` | the CVEs published in each of the last two 24-hour windows are under 30% of the usual count for that weekday (the median of the same window 1 to 8 weeks earlier, at least 4 weeks of history, a usual count of at least 50). Both windows must fall short, so a weekend or public holiday (a single quiet day) never alerts, while two days of a real shortfall, or none at all, do | no |

**Limits.** KEV and EPSS arrive only inside the signed vulnerability release, published every hour, so
their limits follow the bundle's (a fixed 6-hour KEV limit made the banner come and go between two releases; the default
KEV limit moved from 6 to 12 hours): the bundle and KEV 12 hours by default, EPSS the bundle limit plus a day, at least
36 hours (scores are dated by day) and at most the 7 days a release is valid. A platform super admin may set the bundle
limit from 6 to 168 hours in the console (Scanning > Vulnerability data, "How old the data may be"; platform setting
`feed_freshness.limits`, `GET`/`PUT /api/v1/admin/settings/feed-freshness`, fresh step-up and a reason, a critical
audit entry `platform.feed_freshness_limits_changed`, every administrator told), for a site that copies releases to
`VULNFEED_BUNDLE_DIR` by hand. The same limits decide whether a release's KEV and EPSS side data is current
(`source_stale`), so raising them loosens that acceptance too, not only the banner. The bounds keep it honest: under 6
hours the banner would flap between releases, and a release older than 7 days is refused as expired whatever the limit.
A setting that cannot be read gives the strictest limit (6 hours), never looser than what was stored. KEV and EPSS cards show the bundle import's
next run and cycle (20 minutes), not a schedule of their own. `internal/app/feedlimits`, `feedstatus.Limits`.

When `volume_low` clears, the message to the administrators states the state now ("Back to normal: 372 CVEs in the last 24 hours (it was 91 against a usual 386)"); every cleared condition is worded as what holds now, never as the alarm that opened it.

The two corpus checks run only once a bundle was applied, and catch an import that "succeeds" on old data. A feed an
administrator switched off is not checked. The open conditions are stored in the platform setting `feed_freshness.state`
(one alert per condition across restarts and lease moves). The platform administrators get one message when conditions
open and one when they clear (e-mail and the alert webhook); the operator metrics export
`openctem_feed_freshness_alerts{code}` and the `FeedFreshness` Prometheus rule fires on it
([monitoring](../operations/monitoring.md#feedfreshness)).

While a banner condition holds, every signed-in user sees a banner under the header that cannot be dismissed:
vulnerability data is out of date, which data (`sources`: the vulnerability catalog, the known exploited list, the
exploit likelihood scores, in plain words), new vulnerabilities may not be shown, the administrators have been told. It reads
`GET /api/v1/threat-intel/freshness` (any signed-in user, no permission: platform-wide state only, no organization data,
answered from the stored state with no feed or corpus query per request). The emerging-threat list and detail pages show
"Data as of <time>" from the same answer. The platform console says it in one line on Vulnerability data, as an item of
"Needs attention" on Overview, and with a small mark in the header of the other pages. The line opens to each banner condition: the feed,
what is wrong with its data (never loaded, or its age against the limit) and, from an import problem of the same feed,
why and the fix, in the reader's language, with a link to this status (`GET /api/v1/admin/threat-intel/freshness`,
any admin; each condition carries `limit_seconds`, `error_code`, `error_params` and `failing_since` beside the English
`detail` used in e-mails). If the watch itself has not run for 30
minutes, the line says so (`check_not_running`) rather than staying quiet.

In relay mode the relay alerts only on what is its own (no relay sensor online, a failed round); the age of the data is
the watch's. Shipped.

### States

| State | Rule |
|---|---|
| `off` | scheduled sync is switched off (the console asks first: it stops the updates of every organization) |
| `running` | the row says running and was updated within the hour (a longer "running" is an interrupted run) |
| `waiting_for_publisher` | the key set or pointer answered 404 and no bundle was ever applied; turns `stale` after 12 hours |
| `refused` | a signature, key set, sequence, expiry or size guard refused what was offered |
| `failing` | the last attempt failed and the data is not yet stale |
| `stale` | data older than the limit in force: bundle and KEV 12 hours, EPSS 36 hours by default (see Limits) |
| `up_to_date` | none of the above |

### Error codes

`publisher_empty`, `unreachable`, `http_status`, `signature_invalid`, `keyset_rollback`, `sequence_rollback`,
`expired`, `bundle_invalid`, `guard_refused`, `empty_feed`, `not_configured`, `disabled`, `interrupted`, `failed`,
`source_stale`, `blocked_address` (the host or mirror resolves to an address the outbound guard blocks, usually a
private range that is not allowed), `proxy_refused` (the feed proxy answered CONNECT with a refusal; `status`),
`proxy_unreachable` (the feed proxy itself cannot be reached) and `config_invalid` (the server's `VULNFEED_BASE_URL`
was refused at start-up, so the import is off until it is fixed and the API restarted; recorded on the card with
`setting` and `host`). The feed client returns `httpsec.ProxyRefusedError` and `httpsec.ProxyUnreachableError` for the
two proxy cases. Fetchers return typed errors (`feedstatus.HTTPError`, `GuardError`, `Tag`); the bundle verifier reports by
message and is classified by `TagVerify`.

## Who sees what

- `GET /api/v1/admin/threat-intel/sync` (any platform admin): the full view, including the raw `last_error`.
- `GET /api/v1/threat-intel/sync`, `/sync/{source}` and `/stats` (organizations): state and freshness only. No
  error text, host, status code or bundle internals: a failed fetch can name hosts and paths.
- `POST /api/v1/admin/threat-intel/sync` (ops_admin+, audited): queues a background sync of `epss`, `kev`,
  `vulnfeed` or `all` and answers 202 with one result per feed (`queued`, `already_running` or `skipped` with a
  reason: `disabled`, `not_configured`, `rate_limited`). No download or import runs inside the request. A
  single feed that cannot be started answers 409; a feed started less than 15 seconds ago answers 429 with
  `Retry-After`. The outcome shows in the feed's state, which the console polls every 2 seconds while a feed runs.

## One run per feed

A run claims its feed with one conditional update of the status row (`TryStart`): it succeeds only when the
row is not `running`, or has been `running` for more than an hour (an interrupted run). The scheduled
controller and the background job of "Sync now" call the same code, so they never overlap, on one replica or
across replicas; the loser skips quietly. The background job runs the feed's controller pass (fetch, store,
queue the priority recompute, reconcile the KEV flags, emit events), not only the fetch.

## Fetch rules

- KEV and EPSS refuse a snapshot under 90% of the stored catalog.
- A release's copy the collector read longer ago than the feed's stale limit is a failed check (`source_stale`).

Shipped: KEV and EPSS only from the signed release (see the flow above and [feed-transfer.md](feed-transfer.md), "KEV and EPSS"); the platform no longer fetches them itself.

### CISA SSVC (the `ssvc` stream)

The same signed intel manifest carries a third stream, `ssvc`: the SSVC decision points the CISA ADP
container publishes in the CVE List records (CISA Vulnrichment): `exploitation` (`none`, `poc`, `active`),
`automatable`, `technical_impact` and the container's date. Shipped:

- The importer (`internal/app/vulnfeed`) reads the stream when it is newer than the copy held
  (`vuln_ssvc_state.as_of`), parses it strictly (`vulnbundle.ParseIntelSSVC`: unknown exploitation values refuse
  the stream, ids ascending, count as the manifest states) and replaces the global table `vuln_ssvc` in one
  transaction (changed rows upserted, CVEs CISA dropped removed). A copy under 90 % of the stored rows is refused
  (`ErrSSVCShrunk`). A release without the stream (an older collector) leaves the held copy untouched.
- The alert planner reads `vuln_ssvc` next to KEV and EPSS: `active` scores 40 points with the basis
  "exploited (CISA SSVC)", `poc` scores 20 with the basis `poc_public`; the strongest evidence wins and the
  value counts as a public exploit for the possible-match check.
- `EmitSSVC` writes an `ssvc_raised` event when a tracked CVE's value rises. The first apply is a baseline and
  emits nothing.
- Finding priority: `active` gets the CISA KEV treatment and `poc` raises the class one level; the value is
  stored on the finding (`exploit_feed`, source `cisa_ssvc`) beside the scanner's own verdict, and the first
  apply is a quiet baseline (`vuln_ssvc_state.first_applied_at`). See
  [scoring-versions.md](scoring-versions.md), "Feed exploitation evidence". The stream shows in the vulnfeed
  status metadata (`ssvc_as_of`, `ssvc_records`, `ssvc_sequence`), not as a feed card of its own.
- Tables: `vuln_ssvc`, `vuln_ssvc_state`, global reference data with no tenant column.
