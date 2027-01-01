# Tenable.sc sensor connector

Design: [RFC-047](../rfcs/RFC-047-tenable-sc-sensor-connector.md). This page
describes what is built and where it lives.

## Switch

On, as **Beta**: `integration.TenableConnectorEnabled` (decision D-14;
`TENABLE_CONNECTOR_ENABLED` in the web) is true. The connector runs as its own
image (`ghcr.io/openctemio/connector-tenable`, from v0.1.0). Turning the switch
off refuses new Tenable integrations (the connector validator is not wired),
stops registering the sync and coverage controllers and hides the page;
stored rows are kept. It stays Beta until a run against a real Tenable.sc has
confirmed the API details only the documentation states (RFC-047 §12.6), in
particular the unit of `maxScanTime` and the data removal steps of license
rotation (purge and recycle are unverified).

**`maxScanTime`.** The connector (from the release after v0.2.0) sends the
scan's maximum duration in whole hours, rounded up, at least 1: the API
reference states a default of 3600 without a unit, and the user guide names
the setting "Max scan duration (hours)". The connector does not rely on it:
it stops the scan itself at `max_scan_seconds` plus 30 minutes for the import
and reports it partial. When a scan reaches Tenable.sc's own limit,
Tenable.sc creates a rollover scan; the connector deletes the rollover scans
of its own scan.

## Flow

As of v0.19.1 (unchanged on develop since) and openctemio/connector-tenable
v0.2.0. Scheduled or manual sync (`tenablesc.Service.requestSync`,
`internal/app/tenablesc/service.go`) and the connector's side
(`internal/tenablesc/sync.go` in openctemio/connector-tenable):

```mermaid
sequenceDiagram
  autonumber
  box api (tenant-scoped)
    participant H as IntegrationHandler.Sync / TenableSCSyncController
    participant S as tenablesc.Service
    participant DB as Postgres
  end
  box Customer network
    participant C as connector-tenable (sensorkit)
    participant T as Tenable.sc
  end
  H->>S: RequestSync (POST /api/v1/integrations/<id>/sync) or ScheduledSync (every 2 min)
  S->>DB: GetByTenantAndID integration, reconcile the open sync first
  alt an open sync
    S-->>H: AlreadyOpen (the same command)
  end
  S->>DB: ClaimSyncDue - CAS on next_sync_at (schedule only)
  S->>DB: sensors.GetByTenantAndID, not shared, active, reports tenable_sc
  S->>S: syncWindow (full or incremental days), admitGrant connector_sync
  S->>DB: commands insert connector_sync, sensor_id set, expires_at now + 6 h
  S->>DB: metadata.tenable_sync.open_command_id, audit integration.sync_requested
  C->>DB: poll commands every 30 s, dispatch gate re-checks the grant
  C->>C: admit - payload 64 KB, known fields, instance configured, sync allowed, repositories allowed
  C->>T: /rest/system, /rest/status, /rest/analysis (cumulative, patched), hosts, /rest/plugin
  Note over C,T: 5 req/s default, 5 attempts, backoff 1 to 30 s, Retry-After at most 60 s
  C->>DB: v2 reports of 2,000 findings max, tool tenable_sc, coverage incremental, bound to the command
  C->>DB: command completed (counts, version, licence, catalog)
  H->>S: next controller pass - reconcile
  S->>DB: CommandCoverage - every report completed and tool tenable_sc?
  alt settled
    S->>DB: finish - cursor at command start, counts, catalog, ConnectorScope, SetConnected
  else failed, expired or a report failed
    S->>DB: RecordSyncFailure, next_sync_at at most now + 30 min
  end
```

Manual sync answers `409` with the domain code for
`CONNECTOR_SENSOR_UNAVAILABLE`, a disabled integration and a grant refusal
(`IntegrationHandler.syncConnector`); a scheduled sync records a refusal the
owner can fix on the integration and tries again at the next interval. The
window: full when there was no successful or full sync yet, every
`full_sync_days` (default 7, 1 to 90) or after a gap of more than 365 days;
otherwise the days since the last successful sync plus one. The sync interval
is `sync_interval_minutes` (default 360, at least 60).

When a connection that has synced before is refused at a scheduled sync, the
people who may manage connections (owners, administrators and holders of
`integrations:manage` in that organization) get one in-app notice: "Tenable.sc
stopped syncing. Open to see how to reconnect." It is sent once until a sync
succeeds again, and it carries no reason, name or address: the reason is shown
on the connection itself.

## Shape

```
integration (provider tenable, engine tenable_sc, execution_mode sensor,
             sensor_id, instance, min_severity, full_sync_days, repositories)
   │  "Sync now" (POST /api/v1/integrations/{id}/sync, integrations:manage)
   │  or the tenable-sc-sync controller (every 2 min; due by sync_interval_minutes)
   ▼
tenablesc.Service.RequestSync ── connector_sync command, pinned to sensor_id
   │                              (payload: scanner=tenable_sc, instance, integration_id,
   │                               mode, window_days, include, min_severity, repositories)
   ▼
connector image ghcr.io/openctemio/connector-tenable (openctemio/connector-tenable):
a sensor that runs nothing but the connector; keys and URL only there
   │  Tenable.sc /rest/system, /rest/status, /rest/analysis, /rest/plugin, /rest/repository
   ▼
CTIS reports, tool tenable_sc, coverage incremental, bound to the command
   ▼
ingest: RFC-043 network VA identity; mitigated rows → source-asserted resolve
   ▼
tenablesc.Service.Reconcile: command completed + its v2 reports completed →
integration metadata.tenable_sync (cursor, counts, license), status connected
```

## Platform pieces

| Piece | Where |
|---|---|
| Connector config, sync request, cursor, reconcile, schedule | `internal/app/tenablesc/` |
| Schedule controller | `internal/infra/controller/tenable_sc_sync.go` |
| Scheduled-sync claim (compare-and-set on `next_sync_at`) | `IntegrationRepository.ClaimSyncDue` |
| Create/update validation (own sensor, no platform sensor, no credentials, engine `tenable_sc` + mode `sensor` only) | `IntegrationService` + `tenablesc.Service.ValidateConnector` |
| Command types `connector_sync`, `connector_scan` | `pkg/domain/command` (migration `000496`, now in `001146_baseline`) |
| Tool catalog row `tenable_sc` (kind `connector`, never scannable) | migration `000495` (now in `001146_baseline`), `tool.Tool.IsConnector` |
| Source-asserted resolve | `internal/app/ingest/source_resolve.go`, `FindingRepository.ResolveSourceMitigated` |

## Install and grant

The connector is the image `ghcr.io/openctemio/connector-tenable`, run next to
Tenable.sc and paired like any sensor (README of openctemio/connector-tenable).
In the connector dialog, **Get the command** (needs `sensors:pair`) makes a
pairing code that lives 10 minutes and shows one `docker run` command with the
platform's address, the code, its CA pin when the platform has its own CA, and
the image version the product list states. The same dialog then shows the
approval panel (key fingerprint, second factor, `sensors:approve`) and selects
the connector that joined. Approve it with the grant profile
`scan-connector` (or `scan-connector:tenable_sc` to limit it to that tool):
job types `connector_sync` and `connector_scan`, tier ceiling T1, no
credentials, no push ingest, zone-bound like the internal scanner. A sensor at
trust level New only receives syncs (T0); an administrator trusts it before
scans (T1). The narrower `collector:tenable_sc` profile allows syncs only.

## This platform (no connector to install)

The installation can run the connector itself, next to the platform: the
integration's placement is `platform` ("This platform" in the dialog) instead
of a sensor of the organization's own. It serves **exactly one named
organization**, however many the installation has. For every other
organization, and while none is named, the dialog shows the option disabled
and the API refuses it (`PLATFORM_CONNECTOR_UNAVAILABLE`, reason
`not_offered`), at save and at every sync, scan and key fetch. The answer is
the same in both cases, so it does not tell an organization that others exist.
Specification: [tenable-connector-organization](../specs/tenable-connector-organization.md).

### Naming the organization

| | |
|---|---|
| Who | A platform owner, with a fresh second-factor code. Reading needs `platform.sensors.read`. No API key or AI agent can do it. |
| Where | `GET` and `PUT /api/v1/admin/settings/tenable-connector`, body `{organization_id, version}`; an empty id names nobody. A stale `version` is a 409. |
| Screen | The first row of the console's **Platform sensors** page: one of eight states (`state` of the `GET`) with its next step, in English and Vietnamese. Only a platform owner (`platform.settings.network`) gets its buttons. |
| Second approval | When the optional second approval is on, naming an organization that does not have the connector needs a second owner (`tenable_connector.designate`). |
| Audit | `platform.tenable_connector_changed` in the platform's log with the administrator, and a platform change entry in the log of the organization that gains and the one that loses it, without the administrator's identity. |
| Change | The old organization's open connector jobs are cancelled and its connector sensor revoked. Its connections stay and stop running. The connector enrolls again for the new organization: run `./tenable-connector.sh` (the installer's token is single use and unique, so it is replaced). |
| First set-up | With exactly one organization and nobody having chosen, the installer's token names it. With several, the installer registers nothing until an organization is chosen. |
| Upgrade | An installation with one organization keeps running: it is named. With several, nobody is named, and the migration output says how many connections wait. |

| Step | What happens | Where |
|---|---|---|
| Install | The installer generates the token (`TENABLE_CONNECTOR_ENROLLMENT_TOKEN`, `octe_` and 49 letters or digits), gives it to the connector container (`TENABLE_SC_MANAGED=1`), and at every start runs `bootstrap-admin connector-token -if-missing -optional -from-env TENABLE_CONNECTOR_ENROLLMENT_TOKEN -ttl 720h`. Once the organization exists that stores the token's keyed hash as a single-use organization enrollment token of that organization (approved automatically in its first owner's name, grant profile `scan-connector:tenable`) and records its id in the platform setting `connector.tenable_sc_bundled`; the same value again changes nothing. Before the organization exists, or with several and none named, it says so and succeeds. Without `-from-env` it mints a token and prints it once. | `internal/tools/bootstrapadmin/connector_token.go`, `sensorpairing.RegisterEnrollmentToken` |
| Designation | The sensor that enrolled with the recorded token becomes the installation's own connector: its grant becomes Tenable.sc connector jobs only, trusted, allowed to receive credentials; the organization's audit log gets a critical `sensor.grant_changed` row. A new token keeps the old connector designated until its successor enrolls. | `internal/app/bundledconnector` |
| Availability | `GET /api/v1/integrations/tenable-sc/placement` (`integrations:read`): `available`, or the reason `not_installed`, `not_enrolled`, `offline`, `not_offered`. It never names the sensor. | `IntegrationHandler.TenableSCPlacement` |
| Save | `placement: platform`, `base_url` (https; private addresses allowed; literal loopback, link-local, metadata, CGNAT, multicast refused), `repositories` (required), optional `ca_pem`, `allow_scans` with `scan_policies`, `scan_repositories`, `scan_zones`; the API keys as `{"access_key", "secret_key"}`, stored encrypted, write-only. No `sensor_id`, no `instance`. | `tenablesc.ParseConnectorConfigMap`, `ValidatePlatformPlacement` |
| Sync and scan | Pinned to the designated connector. The signed payload carries `endpoint` (URL, CA, allowed operations and lists) and no instance; never the keys. Rotation is refused (it needs an administrator key). | `tenablesc` (`platform.go`) |
| Keys | At claim, the job lists `connector_key` `c1` (class target, consumer the connector handler, audience the job's endpoint, required, never local) only when the claiming sensor is the designated connector of the job's organization and that organization is the named one. The fetch checks it again and answers the decrypted pair sealed to the task's single-use key, or a missing reason. Other connector jobs carry no `secrets` member, so released connectors are unaffected. | `tasksecret` (`GrantSecrets`, `values`), `tenablesc.ConnectorKeyFor/Value` |

The connector refuses the installation's own address ranges
(`TENABLE_SC_DENY_RANGES`) before connecting and runs on its own container
network with no route to the database, the cache or the API internals; it
reaches the platform over https like any sensor. No shared-sensor rule is
involved: the connector is an organization sensor.

`TENABLE_CONNECTOR_DENY_EXTRA` adds ranges and addresses to that list. The
Compose installer (`setup.sh`) fills it on a new install with the host's own
addresses and the subnets of its Docker networks, and `./install.sh` warns
when it is empty. Remove an entry only if Tenable.sc answers there.

### Installers

All installers install the same pieces: the generated token, the
registration step above (after the migrations, before the connector starts),
and the connector container, non-root, read-only, no capabilities, no
published port, its identity in a volume of its own.

| Installer | Default | Network | Organization created later |
|---|---|---|---|
| Compose (`server/deploy`, `docker-compose.tenable-connector.yml`) | On for a host name (`--no-tenable-connector` leaves it out; an IP address host leaves it out like the bundled sensor) | Its own bridge `tenable-connector-net` (fixed `/24`); only the gateway joins it, under the platform's host name. Deny ranges: the stack's network, its own, `TENABLE_CONNECTOR_DENY_EXTRA`. | `./install.sh` again: it registers the token and restarts the connector. The installer also does this right after `--org-name` created the organization. |
| Ansible kit (openctemio/openctem-ansible) | On | Its own egress network; it reaches the platform at its public URL, like the kit's relay sensor. Deny ranges: every network of the kit. | Run the playbook again: it registers the token and restarts the connector. |
| Helm (openctemio/helm-charts) | Off (`tenableConnector.enabled`), like the bundled sensor | A NetworkPolicy: no ingress; egress to DNS, the platform and the Tenable.sc ranges, never the datastores. Deny ranges from values. | `helm upgrade`: the registration runs before the connector restarts. |

Why it is installed by default: it does nothing until an organization
chooses "This platform", holds no Tenable.sc keys at rest (each job brings
them sealed, for that job only), opens no port and idles in a few MB.

A managed connector with no identity clears the SDK's pairing hold when it
starts, so restarting it after the token was registered enrolls it at once.

### This platform or a sensor of your own

| | This platform | A connector of your own |
|---|---|---|
| Organizations | One named by a platform owner | Any |
| What to install | Nothing (the installer did) | The connector image next to Tenable.sc, paired as a sensor |
| Where the API keys live | In the platform, encrypted and write-only; sent sealed to the connector for each job | In the connector's own config file, never in the platform |
| Network path to Tenable.sc | From the platform's host | From wherever you run the connector (any network segment) |
| Rotation (recycle, purge) | Refused (it needs an administrator key) | Allowed with the keys the connector holds |

Every other organization uses a connector of its own: a connector the
installation runs holds the keys of one organization only, and only that
organization's Tenable.sc address aims the installation's network anywhere.

What the platform's connector can reach: the platform (through the gateway)
and, outbound, whatever the platform's host can reach, which is where the
organization's Tenable.sc must be. What it cannot reach: the database, the
cache, the API, the job signer and the console containers (other networks),
the installation's own ranges (refused before connecting even if routed),
loopback, link-local, metadata and similar addresses (always refused).

## Security rules (enforced and tested)

- A connector of the organization's own: the platform never stores or sends
  Tenable credentials or the Tenable URL; the command names an instance label
  only. On this platform the keys are stored encrypted and reach only the
  designated connector, sealed per job (above).
- The command is pinned to the integration's sensor; routing hands it only to
  that sensor, and only while it reports the `tenable_sc` tool.
- The sensor's grant must allow the command (`connector_sync` for syncs;
  `connector_scan`, tool `tenable_sc`, trust "trusted" and tier T1, and the
  targets for scans). The default profile of a paired scanning sensor allows
  neither type, and the collector profile allows syncs only. A sync request,
  scan run or coverage batch the grant refuses is refused before a command is
  queued (`CONNECTOR_GRANT_REFUSES`, `tenablesc.Service.admitGrant`); the
  claim checks the grant again and fails closed.
- The sensor must be one of the tenant's own sensors (tenant-scoped lookup);
  shared platform sensors are refused.
- Another tenant's integration id is not found (sync, update, claim).
- Results are bound to the command and its tool (RFC-040 §5.3); a sync has no
  targets, so it never changes existing assets' flags and never reopens a
  finding a person resolved.
- A mitigated row (`status: resolved` with `source_lifecycle.last_fixed_at`;
  from connectors before CTIS 2.0, `properties.tenable_state: mitigated`) is
  never stored as a sighting. It resolves an open finding
  only from a command-bound report, of the same tool, on the same asset and
  identity, last seen no later than the mitigation, never `false_positive`,
  `accepted`, already resolved or from a human source.
  `INGEST_SOURCE_RESOLVE=off|dry_run|enforce` (default `enforce`: the
  organization's closing mode decides, method `source_reported`).
- Absence never resolves: sync reports are `incremental` and their command type
  is not `scan`.
- Tests: `tests/integration/tenable_sc_use_cases_test.go` ingests the
  connector's own output for a full and an incremental sync
  (`testdata/tenablesc/connector_usecase_reports.json`, produced by
  openctemio/connector-tenable against its Tenable.sc mock) under each closing
  mode, with a second organization holding the same findings.

## Failure texts and the CA

The platform does not keep the text a connector reports for a failed sync: it
classifies it and stores a fixed code and sentence on the job and on the
integration (`internal/app/command/connector_failure.go`). Codes:
`address_refused`, `name_not_found`, `certificate`, `timeout`, `unreachable`,
`keys_missing`, `keys_refused`, `not_tenable_sc`, `refused`,
`connector_outdated`, `too_many_records`, `report_refused`, `sync_failed`.
A failed scan keeps its text unless it describes the network; then only the
parts the coverage rotation acts on stay beside the fixed text. The detail is
in the connector's log.

Stored API keys go only where they were entered for: a change of the
Tenable.sc address or of `ca_pem` is refused unless the request carries the
keys again.

## Scan launch (P1)

A scan whose `scanner_name` is `tenable_sc` is an ordinary OpenCTEM scan
(Scan → Run, schedules, retries, run history), with `scanner_config`
`{integration_id, policy_id, repository_id, zone_id?, max_scan_seconds?}`.

- **Create/update** (`scan.Service` + `tenablesc.Service.ValidateScanConfig`):
  the integration must be the tenant's own enabled connector on one of the
  tenant's own sensors; when the sensor reported a catalog (the
  `connector_sync` result), the policy, scan repository and zone must be in
  it. The sensor's allow-list is enforced again on the sensor.
- **Run** (`scan.Service.triggerConnectorScan`): targets are resolved as for
  any scan (group members, exclusions, attribution, the actor's act scope;
  a scheduled run acts as the scan's creator), then pass the active-probe
  gate once more (`ResolveDispatchTargets`, act scope on). One
  `connector_scan` command, pinned to the connector's sensor, carries the
  allowed targets and the run's pipeline keys, so the run completes or fails
  with the command like any single scan. Expiry: `max_scan_seconds` + 2 h.
- **Results**: bound to the command and its targets; `coverage_type: full`
  only when the Tenable.sc scan completed and imported. The result carries a
  per-target outcome (ctis `target_outcomes`: done, failed unreachable for a
  host that did not reply to a completed scan, unfinished) and reach
  observations; a refused import (licence `Blocked`, import error) fails the
  command with the reason (`IMPORT_BLOCKED ... scan_result_id=<id>` for a
  Blocked import, which imported nothing). A connector scan is never split into follow-ups:
  its unfinished targets (normalized against the command's own targets,
  `command.ConnectorUnfinishedTargets`) end the step partial and are
  recorded on the run (`scan_runs.unfinished_targets`), which the next
  scheduled run plans first and the coverage ledger settles from. Coverage-scoped
  auto-resolve treats a completed full `connector_scan` like a scan command
  (same tool, covered assets only); a `connector_sync` never resolves by
  absence.
- **Sensor**: the connector in the sensor creates the scan definition, launches it,
  polls `scanResult`, stops it on cancel or timeout, pulls the individual
  result and deletes the definition it created.

## Synced assets are in scope

The organization's own scanner is an ownership source: after a successful
sync, the public names and addresses its reports wrote get their exact scope
entries (`easm.ConnectorScope`, called from `tenablesc.Service.finish`):

- Setting `assets_in_scope` in the connector config, default **on**; the
  connector dialog has the switch. Off stops new entries; entries already added
  stay and are listed on the Scope page with origin `connector`.
- **One notice first.** The first successful sync of a connector (existing
  ones included) only tells the administrators that its assets will be added
  from the next sync and where to turn it off (`SyncState.scope_notice_at`);
  later syncs add them. A failed sync adds nothing.
- **Who decided what it syncs.** A member who sees only part of the assets may
  create a connector or change its address, credentials or filters, but then the
  connector is held (`integrations.scope_held_at`): syncs go on, and nothing
  they bring is added to scope until somebody with access to all assets confirms
  the connector once (`POST /api/v1/integrations/{id}/scope/approve`,
  `integrations:manage`, step-up). The confirmation names the `scope_held_at`
  the person saw, so a connector changed in between is not confirmed (409
  `CONNECTOR_CHANGED`). A person with access to all assets who creates or
  changes the connector decides it with that. A new name, how often a full sync
  runs, and turning `assets_in_scope` off hold nothing; every other setting
  does. The first syncs after the hold are full, so what was synced meanwhile
  is added too. The hold is read again at the moment of adding; if it cannot be
  read, nothing is added. Holding and confirming are audited
  (`integration.updated`, `change` = `connector_scope_held` or
  `connector_scope_confirmed`), the administrators get one notice, and the
  connector's card and the answer to a sync say why nothing is added and name
  who can confirm (`scope_confirmers`, for callers with `integrations:manage`).
  Assets and findings are imported as always; only the scope step waits.
  A sync writes only its own part of the row (when it ran, outcome, counts,
  `tenable_sync`), never the settings or the hold, and one that started with
  held settings adds nothing, also when they are replaced or confirmed before it
  ends. A person's change is stored only over the settings it was decided on
  (otherwise 409 `CONNECTOR_CHANGED`). Connectors from before this rule
  are not held, and entries already added stay.
- The assets are the live, tenant-scoped assets the sync command's completed
  reports touched (`IngestReportRepository.TouchedAssetsByCommand`). Only a
  domain, subdomain or public address gets an entry, for exactly its name
  (never a wildcard or range, never a private name, a service, a certificate
  or a host); a name an active entry covers is skipped.
- Entries go through `scope.Service.CreateTargets` as the system (guardrails,
  deny list and signer ledger per item, 200 per batch), with origin
  `connector`; each is audited `scope_target.created` (actor system) and one
  notice per sync names them. Strict scan approval adds nothing.

## Audit

Source-asserted resolve writes one audit entry per report:
`ingest.source_resolved` (enforce) or `ingest.source_resolve_dry_run`
(dry run), with the command id, the count and up to 200 finding ids.

## Rolling coverage and license rotation

The coverage scheduler (`scancoverage`, claim-once across replicas, the target
gate) drives the connector from the asset coverage ledger (RFC-093,
capability `network_va.connector`). Decided: rotation is off by default and
needs an acknowledgement; aging is the recommended mode; purge and recycle
are opt-in and unverified against a real Tenable.sc, and recycle needs a
Tenable.sc Administrator key, configured only on the connector.

- **Opt-in per connector**: `coverage_enabled: true` with
  `coverage_policy_id` and `coverage_repository_id` (optional
  `coverage_zone_id`, `coverage_max_scan_seconds`), plus `batch_size`,
  `license_cap` (optional lower cap) and `safety_margin`.
- **Rotation** (`coverage_rotation`): `off` (default), `aging`, `purge` or
  `recycle`. Anything but `off` needs `coverage_rotation_acknowledged: true`:
  an administrator (`integrations:manage`, audited with the integration
  update) confirms that the customer's Tenable license terms allow rotating
  more assets than licensed.

  | Mode | What frees the license | Needs | Pace | Risk |
  |---|---|---|---|---|
  | `off` | nothing | | what the license holds | none |
  | `aging` (recommended) | 1-day lifetimes, applied at Tenable.sc's nightly cleanup | a dedicated universal rotation repository as the coverage repository | about one batch a day | none: Tenable.sc removes only aged data |
  | `purge` | an imported empty `.nessus` whose `TARGET` lists the previous batch's hosts | operation `purge` and a purge repository on the connector; user keys | one batch after another | unverified; removes every asset sharing an address in a universal repository |
  | `recycle` | a verified replacement repository, then the old one deleted | operation `recycle`, two repository names and an Administrator key on the connector | one batch after another | unverified; repository id changes |

  - `off`: no data is removed. Assets the connector assessed before are
    rescanned without using headroom; new ones only while the license has
    room; the rest stay due (counted as left out by the license).
  - `aging`: the customer's administrator creates a universal repository
    with an IP range covering the coverage targets, every vulnerability
    lifetime 1 day and group access for the connector user, and picks it as
    the coverage repository. Lifetimes are whole days and apply only at the
    nightly cleanup, so `coverage_rotation_wait_hours` is 24-72 (default 26);
    the license guard confirms the capacity before each batch.
  - `purge`: each batch scans into the connector's purge repository (found
    by name on the connector). After the previous batch was ingested, the
    next batch carries `purge {previous_command_id, targets}` (the previous
    command is read tenant-scoped): the connector removes the hosts that
    batch imported, refuses hosts outside its targets and agent
    repositories, and confirms by an analysis query that the addresses are
    gone. The license count is recorded, not required to drop at once
    (Tenable.sc may refresh it later): the license guard before the launch
    refuses a batch that does not fit (`LICENCE_CAPACITY`, retried in an
    hour). A purge it cannot confirm fails with `purge_unverified` and
    pauses rotation.
  - `recycle`: each batch scans into the connector's current rotation
    repository; after the previous batch was ingested, the next batch asks
    the connector to create the other repository from it, verify it, and
    only then delete the old one. A failed check deletes nothing.
  - With `purge` or `recycle`, removal of a batch's data is armed only
    once its results are confirmed stored: every report it filed completed
    under `tenable_sc`, as many reports as the result's `reports`, no asset
    or finding refused or held (the organization's own scope exclusions are
    not refusals), and at least as many saved assets as the result's
    `hosts`. Otherwise rotation pauses with a plain reason ("Paused: the
    last batch was not fully saved, so nothing was removed from
    Tenable.sc.") and the batch's targets stay due. A batch that failed
    after it launched may also have imported results that were never
    ingested: rotation pauses (`rotation_stalled`) the same way. An
    administrator resumes it (`POST
    /api/v1/integrations/{id}/coverage/reactivate`, `integrations:manage`,
    step-up, audited); a resumed purge rotation never purges the paused
    batch, and only a recycle rotation recycles on resume.
  - Every removal the connector reports is audited
    (`integration.updated`, change `coverage_rotation_removed` with the
    repository, the number of addresses and the batch ids, or
    `coverage_rotation_recycled`); the addresses stay in the command.
  - A "fixed" row from a rotation repository never closes a finding. The
    connector does not report them; as a backstop, source-asserted resolve
    drops a mitigated row whose `tenable_repository_id` (on the finding, or
    its asset) is one of the connector's rotation repositories (remembered
    from batch results, `rotation_repository_ids`), and while the connector
    rotates but no rotation repository is known yet, every mitigated row of
    its commands (fail closed). A rotated-out host's findings close only
    when a later batch scans the same machine and its host check proves
    the vulnerability is gone ([Closing by evidence](#closing-by-evidence)). A refusal before launch (the sensor created nothing, error
    "tenable.sc connector refused the job") keeps the pending purge or
    recycle for the next batch and does not stall.
  - A `Blocked` import (`IMPORT_BLOCKED`) imported nothing: it never stalls
    and its targets stay due. The state keeps the result id and the
    batch's targets (`reimport`); the next batch carries
    `reimport_scan_result_id` with those targets, recycles and purges
    nothing, and the connector imports that result again once the license
    guard sees capacity.
- **Sizing and verification**: every batch carries the license guard
  (`licence_guard {new_addresses, headroom}`, the connector's wire key): the
  connector launches only when the license status is `Valid` (it reads
  `/rest/v1/license` on 6.9 and later, else `/rest/status`) and the free
  capacity covers the batch, otherwise it refuses with `LICENCE_CAPACITY`
  before creating anything and the batch's targets stay due (retry after an
  hour). The platform sizes the batch from the license numbers the previous
  batch reported after its import (`active_ips`, `active_ips_before`): with
  rotation, the previous batch's addresses leave the count; the guard stays
  the authority (a host also counted in another repository may not leave
  it).
- **One batch at a time per connector**: the next batch waits until the
  previous `connector_scan` finished and its reports were ingested.
- **Per-target settlement**: dispatch leaves the batch's ledger rows `queued`;
  the batch's outcomes settle them (`SettleConnectorBatch`): assessed →
  `covered`, no reply → `failed` (`unreachable`), unfinished → `due`, a failed
  batch → `failed` with the reason. A license refusal leaves them `due`.
- **Cycle**: the first batch starts cycle 1; after each batch the connector's
  state holds the eligible and assessed counts of the cycle and an ETA; when
  every eligible asset was assessed the next cycle starts
  (`metadata.tenable_sync.cycle*`).
- **Results** close findings only by per-host evidence
  ([Closing by evidence](#closing-by-evidence)), never because a batch did
  not report them.

## Closing by evidence

Tenable.sc forgets hosts: license rotation, aging, purge and recycle remove
them, and a scan that did not log in or did not run a check reports nothing
for it. So the absence of a row never closes a `tenable_sc` finding, and
neither does a "mitigated" row on its own. A finding closes only when a host
check of the same machine, taken after the finding was last seen, proves
the check ran and did not find it (`pkg/domain/vaevidence`,
`internal/app/ingest/va_evidence.go`).

- **Host check**: the connector reports one per scanned host, as the
  machine asset's `tenable_host_check` property (schema `v: 1`): scan result
  id, time, whether the scan completed and the host answered, the
  credentialed login (`yes`, `no`, `failed`, `unknown`), the plugin feed
  version, the policy (families, plugins), the open ports, and what it found
  (`plugin:port/proto`) with whether that list is complete. Only a report
  bound to a connector command of the same tool is read; lists are capped
  (5,000 entries; a capped list is incomplete) and a time more than an hour
  ahead is refused. The platform asks for them when the connector
  supports them ([Configured scope](#configured-scope), `features`). A
  connector release that sends no host checks closes nothing. A check is recorded whether or not its report also lists findings
  (a host whose every finding is fixed reports none), and it is kept only as
  evidence, never as an attribute of the asset.
- **Machine identity**: each sighting remembers its machine (host UUID,
  MAC addresses, FQDN, NetBIOS name, address and repository) in
  `va_finding_keys`. A check is the same machine when the host UUID
  matches, else a MAC matches, else the name matches in the same address
  space, else the address matches in the same address space and neither
  side has a strong id that disagrees. A different host UUID on the same
  address (DHCP reuse, a reimaged host) is another machine: nothing closes.
  An address in the connector's rotation repository counts as the same
  address space as the organization's repositories. Findings stored before
  this change (no remembered machine) match by address only, and never
  against a check that carries a host UUID they cannot confirm.
- **Rule**: the check must be completed, the host alive, the plugin in the
  policy (by id or family), the feed not older than the plugin, the port
  (if any) open, and for a local or combined plugin the login must have
  succeeded. A passive or event plugin is never verified by a scan.
  The newest same-machine check that fails gives the reason the finding
  stays open: `no_check`, `different_machine`, `scan_incomplete`,
  `host_down`, `login_failed`, `not_in_policy`, `feed_older`,
  `plugin_unknown`, `port_not_open`, `result_incomplete`, `passive_check`,
  `identity_unknown`.
- **Mitigated rows** (rotation off): a row Tenable.sc reports mitigated
  closes the finding only with such a check. One that waits for its check
  is evaluated again when the sync settles, once the host checks are in.
- **Rescans** (rotation on, Scan now, rescan after a fix): a completed
  connector scan evaluates the open findings of the machines it checked;
  the run-wide "not reported, so fixed" rule is not used for this tool.
- **Switching rotation on or off** closes nothing and loses nothing: the
  rule is the same in both modes; only where the evidence comes from
  differs, and every evaluation is kept (`va_finding_checks`: result,
  reason, check, time) for the finding page.
- **Isolation**: every read and write filters on the tenant; the
  connector's report is from the tenant's own sensor key; findings from a
  person (pentest, manual, bug bounty, red team), secrets and branch
  findings are never closed this way.

## Configured scope

What Tenable.sc is set to scan: the scan definitions that import into a
repository the connector may read, and the asset lists, repositories and
scan zones they use. It is read only and descriptive: it authorizes no scan,
and it is no proof that an address was scanned.

- **Asked for only when supported.** A connector names the optional job parts
  it supports in its sync result (`features`: `host_checks`, `scope`, kept in
  `tenable_sync.features`). Released connectors refuse a job with a part they
  do not know, so the next sync and scan ask only for named ones. When a
  connector refuses one it named before (it was replaced by an older
  release), the features are forgotten and the following job asks for none.
- **Transport.** Parts of a scope arrive as report extension
  `io.openctem/source_scope` (`v`, `part`, `parts`, `objects`, `gaps`). Only a
  report bound to a `connector_sync` of the same tool is read; every value is
  checked again and capped (`pkg/domain/sourcescope`).
- **All or nothing.** Ingest only stages the parts under the command
  (`connector_scope_parts`). When the sync settles,
  `tenablesc.Service.applySourceScope` applies them in one transaction if
  every part is there. Otherwise the last scope stays and
  `tenable_sync.scope.problem` says why: `incomplete`, `unreadable`, `failed`,
  or `off` (the connector's owner set `read_scope: false`).
- **Absent is not always gone.** An object that is no longer listed gets
  `gone_at` only when its kind was read completely; it keeps its entries and
  is never deleted. An object read incompletely keeps the entries known
  before.
- **What the key cannot see** is in `tenable_sync.scope`: `gaps` per kind
  (`forbidden`, `failed`, `truncated`), `other_scans` (scans into
  repositories the connector may not read, a count) and `extra_repositories`
  (repositories the key reads beyond the listed ones: use a Tenable.sc user
  whose group sees only yours).
- **Storage.** `connector_scope_objects` holds the entries as the source spells
  them (an address, a CIDR block or `first-last`), never expanded to
  addresses.
- **API** (`integrations:read`): `GET /api/v1/integrations/{id}/scope-objects`
  (kind, search, pages; the first entries of each object and the state) and
  `GET /api/v1/integrations/{id}/scope-objects/{object_id}` (every entry).
  Another organization's integration or object is not found.
- **Audit**: `integration.scope_pulled` with counts, when a read changed
  something.

## Scan now and rescan after a fix

A member scans chosen inventory assets through a connector now: "Scan with
Tenable.sc" on an IP address or host, and "Rescan with Tenable.sc" on a
finding the connector reported (its asset), for example after a fix.

- **Route**: `POST /api/v1/integrations/{id}/scans/run` with
  `{"asset_ids": [...]}` (1-50), `scans:write` and the scans module
  (`scan.Service.StartConnectorScan`, `tenablesc.Service.OnDemandScanConfig`).
- **Assets**: read tenant-scoped and through the caller's act scope; an asset
  of another organization, a deleted one or one outside the caller's data
  scope answers 404 (one answer for all, so nothing is confirmed). Each asset
  is scanned by its inventory name.
- **Scan settings**: the connector's coverage policy, repository and zone
  (`coverage_policy_id`, `coverage_repository_id`, optional
  `coverage_zone_id`, `coverage_max_scan_seconds`); without the policy and
  repository the request is refused (400) and asks to set them. Another
  organization's integration, or one that is not a connector, is 404.
- **Run**: one hidden ad-hoc scan per connector, `Tenable.sc on demand:
  <integration name>` (tag `tenable-on-demand`, reused by every request),
  run as a manual run by the caller, so the act scope, the active-probe gate,
  scan windows and scan approval apply exactly as for any scan. The targets
  go to that run only (the stored scan keeps none): two members scanning at
  once never trade targets. The connector's own refusals (sensor not running
  the connector, integration disabled, grant) answer 409 with their codes.
- **Closing the finding**: nothing closes a finding directly. The rescan
  is a retest: it closes a finding only when its host check proves the
  check ran on the same machine and did not find it
  ([Closing by evidence](#closing-by-evidence)), governed by
  `INGEST_COVERAGE_AUTO_RESOLVE` (default `enforce`: the organization's
  closing mode decides; `dry_run` only logs and audits what it would close).

## Web

Behind `TENABLE_CONNECTOR_ENABLED` (`web/src/features/integrations/config/feature-gates.ts`):

- **Settings > Integrations > Vulnerability scanners**
  (`features/integrations/components/scanners/tenable-connector-*`): connect a
  connector on one of the tenant's own active sensors (platform sensors are not
  offered; sensors not reporting `tenable_sc` are marked), instance name,
  minimum severity, full-sync interval, rolling coverage with policy and
  repository picked from the sensor's catalog. Each connector shows its sync
  state and cursor, counts, Tenable.sc version, the allow-list the sensor
  reported, the sync error, and Sync now / Edit / Remove for
  `integrations:manage` only. Older Tenable rows are listed as paused.
- **Coverage panel**: license used / limit (`Meter`), the current batch, the
  next batch's headroom computed as the API does (with rotation, the last
  batch's addresses leave the count), the coverage cycle (number, assessed /
  eligible, ETA), the rotation mode and when and why the next batch waits,
  scan freshness; numbers that need a sync say "Not enough data". A stalled
  rotation shows its reason and Resume rotation (`integrations:manage`, after
  a confirmation).
- **Connector dialog**: license rotation (off, aging (recommended), purge
  and recycle (Beta, unverified), each explained with what it needs; recycle
  says it needs an Administrator key on the connector), the acknowledgement
  it requires, and the aging wait (24-72 h, default 26).
- **Scan now**: "Scan with Tenable.sc" in the asset's Scope and scanning
  section (IP address and host assets) and "Rescan with Tenable.sc" next to
  the retest section of a finding whose tool is `tenable_sc`
  (`TenableScanNowButton`): shown with `scans:write` and `integrations:read`
  when an enabled connector exists; with several the user picks one.
- **Scan wizard**: `tenable_sc` is offered as a scanner only in New/Edit scan
  while the flag is on (`scannerOptions(..., allowConnectors)`), with the
  connector, policy, repository and zone pickers (`TenableScanFields`,
  `CatalogSelect`); Quick scan never offers it.
