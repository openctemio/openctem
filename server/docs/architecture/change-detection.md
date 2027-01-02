# Change detection: what changed in the attack surface

CTEM Discovery is continuous, so the question operators ask most is not "what
do we have" but "what changed". This document covers the three pieces that
answer it: the state-history record, the `asset_discovered` / `scan_completed`
workflow triggers, and the throttled new-internet-facing-asset notification.

## 1. The record: `asset_state_history`

Append-only (UPDATE is blocked, DELETE of rows under 30 days is blocked). The
Activity page (Discovery > Assets > Activity, `/assets/changes`) reads it
through the `/api/v1/state-history/*` endpoints.

| View | Endpoint | Rows | Written by |
|---|---|---|---|
| Appeared | `/appearances` | `appeared` | ingest, for every asset it inserts (report assets, auto-created root domains, DNS-resolved IPs); manual create |
| Disappeared | `/disappearances` | `disappeared` (field `status`, active to stale) | asset lifecycle worker, when no scan has seen the asset within the stale threshold |
| Newly exposed | `/newly-exposed` | `exposure_changed` to `public`, `internet_exposure_changed` to `true` | ingest re-scan merge; manual exposure edit |
| Exposure changes | `/exposure-changes` | every `exposure_changed` / `internet_exposure_changed` | same |
| Shadow IT | `/shadow-it` | `appeared` rows of assets currently in scope `shadow` | derived (asset scope) |

A change of the status by a person writes `status_changed` (field `status`, old and new value) for every asset it changes,
the same for one asset and for many (`POST /assets/{id}/activate|deactivate|archive`, `POST /assets/bulk/status`): who did it,
the reason if they gave one, and `via` when an AI agent or an API key did it. The entry is written in the same statement as the
change (`AssetRepository.BulkUpdateStatus`), so neither exists without the other
([spec](../specs/asset-status-history.md)).

All five share one parameter set: `from`/`to` (or legacy `since`), `limit`/
`offset` with a real `total`, and `internet_facing=true|false` (asset is
currently `is_internet_accessible` or exposure `public`). Each row carries the
asset's current `asset_name`, `asset_type`, `asset_exposure`, `asset_scope` and
`asset_internet_accessible`, loaded with one tenant-scoped query per page.

Before this change several views could never show anything: nothing wrote
`disappeared` or `exposure_changed`, the single `change_type`/`source` filters
were ignored by the repository (so `/appearances` returned every change type),
`/newly-exposed` included assets that stopped being exposed, `/shadow-it`
reported `total` as the page length, and the asset upsert dropped the exposure
ingest inferred for a re-scanned asset still at `unknown` (it now fills that
gap, and never overrides a known exposure).

## 2. Workflow triggers

| Trigger | Fired from | Payload |
|---|---|---|
| `asset_discovered` | `ingest.AssetProcessor.ProcessBatch` via the discovered callback, wired in `internal/server/services.go` | `asset` (first), `assets` (up to 100), `asset_count`, `internet_facing`, `internet_facing_count`, `truncated` |
| `scan_completed` | `scanrun.Service.finishRun` when a run settles `completed`, `partial` or `failed` | `scan.{run_id, scan_workflow_id, scan_id, status, trigger_type, total_findings, completed_at}` |

`asset_discovered` fires only for assets an ingest actually inserted: not for a
re-scan merge, and not for a local asset whose insert lost a concurrent-create
race (`UpsertBatch` returns the persisted id; a mismatch means the row already
existed). It does not fire on manual create: an operator creating an asset by
hand already knows about it, and "discovered" is what automation keys on.

Each matching workflow runs **once per ingest batch** with the batch in the
payload, not once per asset. Trigger filters: `internet_facing_only` (bool) and
`asset_type_filter` (list of asset types).

`scan_completed` takes `status_filter`, a list of the run outcomes it runs on
(`completed`, `partial`, `failed`). Without one it fires on `completed` runs
only, so an automation written for a successful scan never starts on a failed
one; "scan failed: alert" is `{"status_filter": ["failed", "partial"]}`. Any
other value is refused on save (`INVALID_TRIGGER_CONFIG`). A canceled run fires
nothing.

## 3. Notification: new internet-facing assets

`internal/app/assetdiscovery.Notifier` receives two ingest callbacks:
newly created assets, and existing assets a re-scan turned internet-facing. It
keeps the internet-facing ones and emits, per tenant:

- an in-app notification (`asset_discovered`) that follows what each reader
  may see ([notification system](./notification-system.md#asset-discovery-notices)),
- notices to the people and teams who own the assets, and
- an outbox event `new_asset`, delivered to the tenant's notification
  integrations (Slack, Teams, email, webhook, Splunk HEC) that enabled it.
  `new_asset` is exempt from the per-integration severity filter: its severity
  is a fixed label, not a finding severity.

Throttle, per tenant: the ingest callbacks only add the assets to a queue in
the database (`new_asset_pending`, one row per asset). Every server copy sweeps
the queue; a tenant is due when no window is open and its oldest row is 30
seconds old (so that the ingest has attributed the asset first). One copy claims
the tenant's window row (`new_asset_windows`, `FOR UPDATE SKIP LOCKED`), sends
one notice for everything settled, removes those rows and opens a 15-minute
window. A recon run that creates 5,000 assets across 200 batches therefore
produces a few notices, not 5,000.

The queue and the window survive a restart, and several copies send one notice.
A failed in-app write leaves the rows queued for the next sweep. A copy that
dies between sending and committing can send the same notice twice. A deleted
or rejected asset is dropped from the queue without being named.
