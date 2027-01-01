# Scan zones

> RFC: [RFC-023](../rfcs/RFC-023-scan-zones-and-scanners.md) Phase 1 (D3–D7
> layers 1–2, D14, D16, §5, §6, §11, §12). Vocabulary: [sensors.md](sensors.md).

A **scan zone** is a tenant-owned set of address ranges plus the sensors that
may scan them. Zones answer "who can reach this address"; scope answers "may we
scan it" (D17). Zones are opt-in: a tenant without zones dispatches exactly as
before.

## A zone is also the sensor pool

There is no separate pool entity. The sensors assigned to a zone share that
zone's work: a command routed to a zone can be claimed by any of its sensors
(layer 2), so adding a sensor to a zone adds capacity, and a sensor that stops
claiming leaves the work to the others (leases expire and the command is
claimed again). Keep the two grouping ideas apart:

- **Zones** are infrastructure: which sensors can reach which ranges, and who
  shares the work.
- **Asset groups and scan targets** are scope: which assets a scan covers.

A dedicated pool (several replicas of one sensor, each with its own instance
identity) is only needed for autoscaled deployments; until then a zone with
several sensors is the pool.

## Data model (migration 000231)

| Table / column | Purpose |
|---|---|
| `scan_zones` | `tenant_id`, `name` (unique per tenant, case-insensitive), `description`, `is_default` (at most one per tenant), `ranges cidr[]`, `created_by`, timestamps. Only the default zone may have no ranges. |
| `scan_zone_sensors` | `(tenant_id, zone_id, sensor_id)`. Composite foreign keys to `scan_zones (tenant_id, id)` and `sensors (tenant_id, id)`: a zone and a sensor of different tenants cannot be linked, whatever the caller does. The insert additionally refuses platform sensors. |
| `scans.scan_zone_id` (migration 000236) | The zone picker: the zone a scan pins its targets to; NULL = Automatic. No foreign key: a scan whose zone is gone fails its trigger (`SCAN_ZONE_NOT_FOUND`) rather than falling back to automatic routing; deleting a zone that scans pin is refused (409 `ZONE_IN_USE`). |
| `commands.scan_zone_id` | The zone a command was routed to. No foreign key on purpose: a dangling id keeps the claim predicate failing closed. A zone with pending/acknowledged/running commands cannot be deleted (409). |
| `sensors` constraint `uq_sensors_tenant_id_id` | Target of the composite key. |

`scan_networks` (RFC §5, D15) is Phase 4 and not created: nothing in Phase 1
reads a network.

### Range validation (RFC §11)

`pkg/domain/scanzone.ParseRanges` accepts an address, a CIDR (host bits are
masked) or an inclusive range `a-b` (expanded to at most 16 CIDRs). IPv4-mapped
IPv6 becomes IPv4. The list is sorted, deduplicated and contained prefixes are
dropped. Rejected:

- anything overlapping the deny list: `0.0.0.0/8`, `127.0.0.0/8`,
  `169.254.0.0/16` (IMDS), `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`,
  `fe80::/10`, `ff00::/8` (so `0.0.0.0/0` and `::/0` are rejected too);
- IPv4 wider than `/8`, IPv6 wider than `/32`;
- more than 256 prefixes per zone; more than 500 zones per tenant.

## Routing at trigger time (layer 1)

`internal/app/scan/zones.go`, called from `trigger.go` after targets are
materialised (direct targets + asset-group members, scope exclusions removed,
failing closed, as in api#555).

1. Load the tenant's zones. None → the pre-zone path, unchanged. Lookup error →
   the trigger fails (no zones known, no safe dispatch).
2. Tools whose `supported_targets` are only `file`/`repository`/`container`
   (SAST, SCA, secrets, IaC) are not network scans and are not routed (D20).
3. `scanzone.Router` assigns each target:
   - address or CIDR → the zone with the **narrowest** range holding all of it;
   - zones tied at that narrowest width: with the **same** assigned sensors, the
     first by name, then id (the same sensors scan either way); with
     **different** sensors they are different sites reusing the range (two
     offices, an office and a cloud network), so the target is uncovered with
     kind `ambiguous_zone` (refusal code `ambiguous_zone`, fix `pick_zone`)
     and is never sent to a zone picked by name (research 466 D9). A scan
     pinned to one zone (the zone picker) routes there. The same applies to a
     hostname whose addresses tie. Saving a zone returns `same_range_zones`
     (other zones of the organization that hold one of its ranges exactly), so
     the console can warn before scans ask. Zones of another tenant never tie:
     routing reads the tenant's own zones only;
   - hostname → resolved with `SCAN_ZONE_RESOLVER` (the platform's own resolver,
     or a public recursive resolver on self-service installs so that tenants
     never resolve names through the platform's internal DNS; 3 s per
     lookup, 8 concurrent); the narrowest zone holding any resolved address.
     The platform never resolves a name only a network knows: a single label
     (in any form: bare, URL, `host:port`), a special-use suffix (`.local`,
     `.internal`, `.localhost`, `.home.arpa`, `.arpa`, `.invalid`, `.svc`,
     `.cluster.local`), a label outside letters, digits and hyphens, a
     numeric last label, or a name in the platform host's hosts file. Such a
     name is unresolved for the platform without a lookup (a sensor's own
     answer still routes it), and the shared-sensor check treats it as
     internal. Every other name is looked up rooted, so the resolver's search
     domains never apply. No answer ever names the address a name resolved
     to: it may come from the platform's own network.
     The sensors' own answers count too ("Vantage resolution" below): a name
     only an internal sensor resolves, to a private address of that sensor's
     zone, routes to that zone;
   - public and in no range → the **default zone**; with no default zone it is
     *unzoned* and dispatched as before zones (any tenant sensor);
   - private (RFC 1918, CGNAT, ULA) and in no range, a CIDR only partly inside
     a zone, an address in the deny list, a hostname resolving to such an
     address, or a hostname that does not resolve → **uncovered**. For a
     scan whose tool only looks names up (`dnsx`, `subfinder`) a hostname
     that does not resolve is routed as a public target instead: finding out
     whether it resolves is the job (`active-probe-gate.md`, "Lookup-only
     jobs and names with no DNS answer").
4. Targets of a zone are batched: `targets_per_job` per command for scanners
   that read a target list (nuclei, tenable, nessus), one per command for every
   other scanner. At most 1000 commands per run.
5. Each batch is pinned to the **least busy** healthy sensor of its zone that
   has the scan's tool (fewest pending/acknowledged/running commands pinned to
   it, then `current_jobs / max_concurrent_jobs`, then name), balancing within
   the run. Healthy = `status='active'`, `health='online'`, has heartbeated, key
   not expired, pulls jobs (daemon/worker). Phase 2 adds approval state.
6. A zone whose sensors are all unhealthy gets its batches **unpinned but
   stamped** with the zone: they wait for a zone sensor (warning on the run). A
   zone with no sensors assigned makes its targets uncovered.

   **Sensor readiness at plan time** (research 466): a batch is not sent to a
   zone none of whose active sensors could take it. Every assigned sensor with
   `status='active'` counts, online or not. When the job is above T0 (the tier
   the grant gives its tool) and every such sensor is New, its targets are
   uncovered with kind `zone_sensor_new` (refusal code `zone_sensor_new`, fix
   `trust_sensor` with the sensor `id`, needs `sensors:grant:widen`). When a
   target is private (RFC1918 or IPv6 ULA, or a name resolving to one) and
   every sensor that could run the job reports that its host refuses private
   targets (`allow_private: false` in its local policy report, sent with or
   without a policy file; or an enforced policy without `allow_private`), the
   kind is `zone_sensor_no_private` (fix `allow_private_targets`: the host
   owner runs `sudo touch /etc/openctem/allow-private`; an older sensor needs
   `SENSOR_ALLOW_PRIVATE_TARGETS=1` and a restart). A
   passive (T0) job on a New sensor still routes, a tool the platform does not
   know is left to the claim, and a sensor that never reported is left to the
   sensor. Batches are pinned only to an online sensor that passes both checks;
   with none online they wait in the zone. The scope check (dry run) answers the
   same two codes. The claim (grant) and the sensor (its switch and policy)
   still decide every job; this check only narrows what is sent.
   An organization with no zone at all refuses a run whose only targets are
   private addresses with `INTERNAL_TARGET_OUTSIDE_ZONES`; its
   `details.refused` lists those targets (a sample) with code `zone_none`
   and the `add_zone` fix. Every refusal panel of the console (run, quick
   scan, scan create and edit) offers "Create a zone for these ranges" to a
   person with `sensors:zones:write`: the zone dialog opens with exactly
   those ranges, and the zone API decides as usual.
7. Zone batches are never platform jobs (D14). Unzoned public batches keep the
   pre-zone platform/tenant rules.
8. Every uncovered target is listed in the run's `dispatch_warnings` (with its
   reason) and `uncovered_targets`; `zone_routing` summarises the routing. If no
   target is left, the trigger is refused and the refusal names each reason with its targets and the next step, grouped by kind (`uncovered_targets[].kind`: `unresolved`, `outside_zones`, `partly_covered`, `outside_selected_zone`, `ambiguous_zone`, `zone_no_sensor`, `zone_sensor_new`, `zone_sensor_no_private`, `sensor_policy`, `deny_list`, `invalid`), with every target in `details.refused` (code `unresolved`, `zone_none`, `ambiguous_zone`, `zone_no_sensor`, `zone_sensor_new`, `zone_sensor_no_private`, `deny_list`, `invalid_target`). When every target is a name that does not resolve in DNS the code is `NO_RESOLVING_TARGETS` and the message says only that (a fact about the names, no zone wording); otherwise `NO_ZONE_COVERAGE` (or `SENSOR_POLICY_REFUSED` when sensor policy is the only reason). The message never carries the scan's name or an id. A run that leaves targets uncovered ends **`partial`**, never `completed`, even when every job succeeded (it fires only the `scan_completed` automations whose `status_filter` includes `partial`).

Each batch payload carries only its own targets: `targets`/`target`, a
`scanner_config` whose `targets`/`target` keys are rewritten to the batch
(quick scans store their list there), and a run context without the run-wide
`targets`, `scanner_config`, warnings or routing report. The protocol-v1 wire
shape is unchanged.

**Workflow scans** whose routed targets form one zone group (one zone, or all
unzoned) run as one scan run. The run is stamped with the zone (`scan_zone_id`
in the run context) and every step command, including those the scan run
service schedules later, is stamped with it and left to the zone's sensors.

### Workflow runs over several zones

A workflow scan whose routed targets form several zone groups is not refused:
it runs as one **zone run** per group under a **parent run**
(`internal/app/scan/zone_split.go`). The groups are computed per target from
the router's plan: one per zone that has sensors (first-seen order), plus the
unzoned public targets. A zone without sensors gets no zone run; its targets
are uncovered on the parent, with the reason.

- Each zone run is an ordinary workflow run created by the same path as an
  unsplit run, with its own copy of the run context: its targets, the zone
  stamp (none for the unzoned group, which routes to shared or organization
  sensors exactly as an unzoned run does), and `zone_split`
  (`parent_run_id`, `zone_id`, `zone_name`, `part`, `parts`). Its scan windows
  are checked with its own zone. A group that is refused (a window that never
  opens, for example) is listed on the parent with its reason; when every
  group is refused nothing is created and the trigger fails as before.
- The parent (`scan_runs.parent_run_id IS NULL`, no steps, no commands) holds
  the scan's schedule occurrence and its concurrency slot: zone runs never use
  the per-scan or per-tenant limits, and the parent counts once. Its run
  context lists the groups (`zone_split.groups`: zone, targets, `started` with
  the zone run id, or `refused` with the reason) and the uncovered targets.
- A zone run links to its parent with `scan_runs.parent_run_id` (composite
  foreign key on `(tenant_id, parent_run_id)`, so both are in one tenant).
- The parent settles when its last zone run finishes
  (`ScanRunRepository.SettleSplitParent`, and `SettleSplitParents` after each
  pass of the timeout controller for zone runs the reapers ended): completed
  when every zone run completed, canceled when every one was canceled, failed
  when none produced results, partial otherwise; findings are summed. Only the
  parent is recorded on the scan (summary, run list, automatic retry) and
  handed to the run-settled callback. Canceling the parent cancels its open
  zone runs.
- `GET /api/v1/scan-runs/{id}` returns `parent_run_id` and `zone_split`; on a
  parent each group carries its zone run's status and findings. The run detail
  shows a "Scan zones" section with one row per zone and a link to each zone
  run; a zone run links back to its parent.

The routing preview answers `zone_runs` (how many zone runs a workflow trigger
starts) instead of an error.

### Run completion with batches

All batch commands of a single scan share the run's one step run
(`commands.scan_run_step_id`). `scanrun.Service.OnStepCompleted/OnStepFailed` ask
the command repository (`command.StepBatchGate`) for the batches of the step:
while one is still active nothing is recorded; when the last one finishes, the
caller that wins `UPDATE scan_run_steps SET completed_at = NOW() WHERE completed_at
IS NULL` records the outcome once: completed with the summed `findings_count`,
or failed ("k of n scan batches failed: <first error>", no generic retry, since
that would re-dispatch without zone routing). A step with one command keeps the
original behaviour.

### Zone picker (selected zone)

A scan may pin its targets to one zone (`scan_zone_id`, "Automatic" when
null). Its ranges are always enforced (RFC D5): routing uses a router over that
zone alone, so a target it holds goes to it even when a narrower zone also holds
the target, and every other target is uncovered with the reason
`outside the selected scan zone "<name>"`; public targets too, unless the
selected zone is the default zone. Deny-list and DNS failures keep their own
reason. Workflow scans follow the same rule, so pinning a workflow to a zone keeps
it in that zone instead of splitting it into zone runs. Non-network tools are not routed, so the picker does not apply to
them. A pinned zone that no longer exists fails the trigger closed
(`SCAN_ZONE_NOT_FOUND`); `dispatch.zone_routing.selected_zone_id` records the
choice on the run.

### Routing preview

`POST /api/v1/scan-zones/preview` runs the trigger's own steps for a scan about
to be created, read-only: creation's target validation (with zone admission of
private targets), asset-group expansion, scope exclusions, the zone router
(selected zone included), batching and least-busy sensor pinning, or the
workflow zone groups. It creates no scan, run or command. Hostnames are
resolved at preview time, as a trigger would, so the answer can change with DNS
and sensor health. What a trigger would refuse is returned in `error` rather
than as an HTTP error.

### From the scope dialog

A person who adds a private address or range to the scope chooses in the same dialog which sensor reaches it
([spec](../specs/private-range-sensor.md)). `scanzone.PlanReach` decides what changes, on the zones as they are inside the
transaction: a zone that holds the range and has no sensor gets the sensor; otherwise the range joins the oldest zone that
contains only this sensor, or a new zone named after it. No other zone changes. The choice needs `sensors:zones:write`. For an
entry that waits for approval it is kept in `scope_sensor_choices` and applied by the last approval, after the right of the
person who chose and the sensor are checked again. The zone changes are audited like any other, with the approver
(`scope_entry_approved_by`). An entry whose private range no sensor reaches says so in the scope list; that is read from the
zones each time, never stored.

## Vantage resolution (split-horizon DNS)

A company network often answers names differently inside and outside
(split-horizon DNS): `intranet.example.com` has no public answer, or a public
one, while the internal resolver answers `10.20.0.5`. The platform's resolver
sees only the outside view, so such a name used to be refused as "does not
resolve".

- **Stored per sensor.** Every report bound to a command of one of the
  organization's own sensors records, per host name it carries, the
  addresses the report gives for it (`ip_addresses` and its synonyms) in
  `name_resolutions` (tenant, name, sensor, the command's zone, at most 16
  addresses, observed time; one row per name and sensor, newest wins). The
  observer is the authenticated sensor and the zone is the command's
  routing, never a value from the report. Shared sensors, unbound and
  trusted reports record nothing. A sensor of another tenant cannot write
  under a tenant (the insert checks the sensor's tenant).
- **Read by the router.** Trigger routing, the dispatch gate and the command
  gate read the answers of the names they route, observed within the resolve
  TTL (7 days), for the tenant only. For each name:
  1. a sensor's answer with a private address that routes to that sensor's
     own zone (the command's zone, else a zone the sensor is assigned to)
     routes the name there. A private answer from a sensor of another site,
     or of no zone, places nothing;
  2. else the platform's answer, as before;
  3. else, when the platform has none, a sensor's public answer places the
     name as a public target (default zone, else unzoned);
  4. else the name is `unresolved`: neither the platform nor any sensor of
     the organization resolves it.
  When the platform's answer differs from the sensor's (split horizon) the
  route follows the sensor's view and the gate logs both. A failed read of
  the answers routes by the platform's answer only, which never sends a
  target anywhere it would not have gone.
- **Never a scope grant.** Private space is in scope only inside the
  tenant's zones, and step 1 already requires the address to be in the
  observing sensor's zone. The dispatch gate also checks every such address
  against the scope exclusions and the ownership gate: an excluded or
  rejected address refuses the name (`vantage_out_of_scope`). A failed check
  stops the dispatch (fail closed). Private targets never go to shared or
  platform sensors: a name placed by step 1 is in a zone, and only the
  zone's sensors claim it.
- **What the sensor dials.** The platform sends the name, never an address.
  The sensor resolves it when the task starts and its local policy checks
  every address (`targets.allow`, the job's zone rule on a shared sensor);
  a confined task's forwarder dials only those admitted addresses, so a
  name that rebinds afterwards reaches nothing new. A sensor running its
  tools without confinement (no user namespaces) checks the addresses
  before the run, but the tool resolves again by itself.
- Public addresses of such a name may go to any eligible sensor of the
  organization, the internal one included: one internal sensor can run a
  whole workflow over public and internal names.

## Claim predicate (layer 2)

`GetPendingForSensor` (poll) and `ClaimForSensor` (acknowledge) share
`zoneClaimPredicate`: a command with `scan_zone_id` is offered only to a sensor
assigned to that zone, in the same tenant, that has the command's tool
(`payload.scanner`, or `payload.preferred_tool` for workflow steps). This holds
for pinned commands too, and after the lease reaper (`RequeueExpiredLeases`)
unpins a command whose lease ran out, so a re-queued zone job can only move to another sensor
of the same zone. Unassigning a sensor unpins its pending commands of that zone.
Commands without a zone keep the pre-zone rule (pinned to me, or unpinned).

## Scan windows of a zone

Freeze windows were replaced by scan window policies (RFC-067,
[scan-windows.md](scan-windows.md)); every freeze window became a blackout
policy (migration `001760`). A policy whose selector names a zone
(`scan_zone_ids`) governs only the work routed to that zone
(`commands.scan_zone_id`); a policy without a selector governs the whole
organization. The claim, the trigger and the scheduler apply them; a manual
run during a blackout waits instead of being refused.

## Scan creation (D6)

Private targets are refused at creation unless a zone of the tenant covers
them; then they are accepted and later scanned only through that zone. Loopback,
link-local and every other deny-list address stay refused. Tenants without
zones keep refusing all private targets.

## Results

Findings and assets are not stamped with a zone yet; the zone is recorded on
the command (`commands.scan_zone_id`). Per-record provenance (sensor, zone) is
Phase 2 (D21).

## Coverage view (V3)

`GET /api/v1/scan-zones/coverage` counts the tenant's inventory addresses
(assets of type `ip_address` or `host` whose name is one IP address):
inside a zone range, public outside every range, private outside every range
(scans skip these). Per zone: assigned and healthy sensors, addresses inside.
Warnings: `no_sensors_assigned`, `private_ranges_without_healthy_sensor`,
`default_zone_without_healthy_sensor`, `private_addresses_outside_zones`,
`public_addresses_without_default_zone`.

## Audit

`scan_zone.created`, `scan_zone.updated` (with changes), `scan_zone.deleted`,
`scan_zone.sensor_assigned`, `scan_zone.sensor_unassigned`; resource type
`scan_zone`.

## Known limits (Phase 1)

- Hostnames are resolved at trigger time from the platform's DNS and from
  the sensors' stored answers (vantage resolution); the sensor resolves
  again when it scans. The run's routing view does not yet show which
  sensor's answer placed a name (the gate logs it).
- A range spanning two zones is not split; it is reported uncovered.
- Routing covers `scan/trigger.go`. The Tenable coverage dispatcher and
  validation jobs do not use zones yet.
- A zone deleted while a trigger is creating its commands leaves those commands
  unclaimable (fail closed); they expire.
- A zone has no network path of its own: its sensors reach its ranges
  directly, or through whatever proxy their environment sets. Per-zone proxies
  (egress profiles) are proposed in
  [RFC-034](../rfcs/RFC-034-sensor-network-egress.md); see
  [sensors.md](sensors.md#network-egress-and-proxies-rfc-034-proposed).
- Routing does not know what a sensor can reach: an internal sensor without
  internet egress may claim an unzoned internet job, and overlapping private
  ranges at two sites cannot be told apart (no network on zones or assets).
  Reachability-aware routing (sensor network self-description, per-target
  reach outcomes, networks, vantage) is designed in
  [RFC-089](../rfcs/RFC-089-reachability-aware-routing.md).

## UI contract

For the Scan zones tab (Settings → Sensors) and the New-scan screen. All routes
use the JWT tenant; errors use the standard `apierror` body
(`{"code","message"}`).

| Method and path | Permission | Request | Response |
|---|---|---|---|
| `GET /api/v1/scan-zones` | `sensors:zones:read` | — | `{"data": [Zone], "total": n}` |
| `GET /api/v1/scan-zones/coverage` | `sensors:zones:read` | — | `Coverage` |
| `GET /api/v1/scan-zones/{id}` | `sensors:zones:read` | — | `Zone` |
| `POST /api/v1/scan-zones/preview` | `sensors:zones:read` | `{"targets"?: [string], "asset_group_ids"?: [uuid], "scan_type"?: "single"\|"workflow", "scanner_name"?, "targets_per_job"?, "scan_zone_id"?: uuid\|null}` | `Preview` |
| `POST /api/v1/scan-zones` | `sensors:zones:write` | `{"name", "description"?, "is_default"?, "ranges": [string]}` | `201 Zone` |
| `PATCH /api/v1/scan-zones/{id}` | `sensors:zones:write` | any of `name`, `description`, `is_default`, `ranges` | `Zone` |
| `PUT /api/v1/scan-zones/{id}/sensors/{sensorId}` | `sensors:zones:write` | — | `Zone` (idempotent) |
| `DELETE /api/v1/scan-zones/{id}/sensors/{sensorId}` | `sensors:zones:write` | — | `204` |
| `DELETE /api/v1/scan-zones/{id}` | `sensors:zones:delete` | — | `204` |

```
Zone = {
  "id", "tenant_id", "name", "description", "is_default": bool,
  "ranges": ["10.20.0.0/16", "fd00:20::/48"],   // normalised
  "sensor_ids": ["<uuid>"], "created_by"?, "created_at", "updated_at"
}
Coverage = {
  "inventory_addresses", "in_zones", "outside_public", "outside_private": int,
  "has_default_zone": bool,
  "zones": [{"zone_id", "name", "is_default", "has_private_range",
             "assigned_sensors", "healthy_sensors", "addresses"}],
  "warnings": [{"code", "zone_id"?, "message"}]
}
```

```
Preview = {
  "zones_enabled": bool, "routed": bool, "not_routed_reason"?,
  "resolved_targets", "excluded_targets": int,
  "excluded": [string],                                  // first 100
  "targets": [{"target", "status": "zone"|"unzoned"|"uncovered",
               "zone_id"?, "zone_name"?, "sensor_id"?,  // sensor its job is pinned to
               "reason"?, "addresses"?: [string]}],      // first 500
  "zones": [{"zone_id", "zone_name", "targets", "jobs", "queued_jobs", "sensor_ids"}],
  "unzoned_targets", "uncovered_targets", "jobs", "targets_per_job": int,
  "selected_zone_id"?, "warnings": [string],
  "error"?: {"code", "message"}   // NO_TARGETS, ALL_TARGETS_EXCLUDED, NO_ZONE_COVERAGE,
                                  // ZONE_SPLIT_REQUIRED, TOO_MANY_JOBS, INVALID_TARGET
}
```

`status`: `zone` is routed into a zone (no `sensor_id` = no online sensor yet,
the job waits in the zone); `unzoned` is dispatched as before zones (tenant
without zones, no default zone, or a tool zones do not apply to); `uncovered` is
not scanned, `reason` says why. The preview returns `404` for a `scan_zone_id`
or asset group not in the tenant.

Scans: `POST /api/v1/scans` and `PUT /api/v1/scans/{id}` accept
`scan_zone_id` (`""`/omitted on create = Automatic; on update omitted =
unchanged, `""` = Automatic); the scan response carries `scan_zone_id`
(`null` = Automatic). A zone that is not the tenant's is a `400`.

The domain codes named below (`ZONE_NAME_TAKEN`, `DEFAULT_ZONE_EXISTS`,
`ZONE_IN_USE`, `TOO_MANY_ZONES`, and the trigger refusals) are returned in the
error body's `code`; other errors keep the generic code (`BAD_REQUEST`,
`NOT_FOUND`, `CONFLICT`).

Status codes to handle: `400` invalid range or name (message says which range
and why), `404` zone or sensor not in this tenant, `409` duplicate name
(`ZONE_NAME_TAKEN`), second default zone (`DEFAULT_ZONE_EXISTS`), or deleting a
zone with queued/running jobs or that scans pin (`ZONE_IN_USE`; the message
says which).

Scan runs: `GET /api/v1/scan-runs/{id}` now returns a `dispatch` object
when the trigger recorded one:

```
"dispatch": {
  "resolved_targets": 5, "excluded_targets": 1,
  "warnings": ["db01.corp.example not scanned: hostname did not resolve ..."],
  "uncovered_targets": [{"target", "reason"}],          // first 100
  "zone_routing": {
    "jobs", "targets_per_job", "unzoned_targets", "uncovered_targets",
    "zone_id"?,                                          // workflow runs
    "selected_zone_id"?,                                 // the scan's zone picker
    "zones": [{"zone_id", "zone_name", "targets", "jobs", "queued_jobs", "sensor_ids"}]
  },
  "sensor_routing": "tenant" | "platform"               // single-scanner runs
}
```

`resolved_targets` counts the direct targets plus the members of **every**
asset group of the scan (`asset_group_ids`), deduplicated, after scope
exclusions; the 10,000-target cap applies to all groups together. An empty
group is named in `warnings`.

A group member is one asset of the scan's tenant, read by asset id in keyset
pages. It is dispatched by its name, but scope exclusions are tested against
every value that names it: the name, its known addresses
(`properties.ip_addresses`, legacy `properties.ip`) and, for a repository,
its URLs. A host whose address is in an excluded network is therefore
excluded. Archived members are not scanned; their count is in `warnings` and
in the run context as `archived_target_count`. Stale and inactive members
are still scanned, because a scan is how they are seen again.

`sensor_routing` is decided once, before the run is created. Nothing falls
back silently (D14): `sensor_preference: platform` with an asset group, an
internal target, a zoned target, or a tenant without platform access refuses
the trigger (`PLATFORM_SENSOR_REFUSED`). In `auto` mode a failed sensor lookup
keeps the job on tenant sensors and adds a warning.

Trigger errors the New-scan screen should explain: `SCAN_ZONE_NOT_FOUND`, `NO_ZONE_COVERAGE`,
`ZONE_SPLIT_REQUIRED`, `TOO_MANY_JOBS`, `NO_TARGETS` (the scan resolves to no
target: empty asset groups and no direct targets), `ALL_TARGETS_EXCLUDED`,
`PLATFORM_SENSOR_REFUSED` (all `400`). No run or command is created. Scan creation with a private
target outside every zone fails with `400` naming the target.

UI permission constants to add: `sensors:zones:read`, `sensors:zones:write`,
`sensors:zones:delete`. Audit-log labels: the five `scan_zone.*` actions and
resource type `scan_zone`.
