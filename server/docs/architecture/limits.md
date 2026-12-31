# Limits and feature denies

Every organization is **unlimited and may use every feature** unless someone set a limit or a feature deny for that organization:

- the **instance operator** (a platform administrator of this installation),
  in the console;
- a **source** plugged into the entitlement service. A self-hosted install
  has none. A hosted service runs a control plane that writes limits and
  denies through the internal API.

So a self-hosted install with default settings shows nothing limit-like: no
Usage and limits page, no badges, no prompts. An installation that serves
several customers (a hosting provider, a group with subsidiaries) uses the
same limits to cap each organization, in neutral words.

Limits are capacity caps, not a security boundary.

The monthly AI tokens are not one of these limits. The platform's figure applies
only to calls on the platform's AI; an organization on its own AI key has only
the stop it sets itself, if any ([ai-triage.md, Cost controls](ai-triage.md#cost-controls)).

## The one service

`internal/app/entitlement.Service` answers every question about limits and
features. Nothing else checks a limit or a feature:
`tests/unit/entitlement_keys_test.go` fails on such a check anywhere in the
API or the web console, and lists every key below.

| Call | Use |
|------|-----|
| `Check(tenant, key, delta)` | refuses an addition over the limit (`*limits.ErrLimitReached`); fail-closed |
| `Headroom(tenant, key)` | how many more may be added, for a batch that admits part of its rows; fail-closed |
| `Effective(tenant)` | limits with usage, denied features, `over_limit`, `applies` |
| `NotEntitled(tenant)` | the modules the organization may not use (module gate, jobs, console) |
| `Allowed(tenant, feature)` | a named feature below module level |
| `Usable(tenant, feature)` | a named feature that may keep running: allowed, or inside its read-only grace |
| `CheckOrgsPerUser(user)` | the per-person cap on self-service organizations |
| `ApplyControlPlane(...)` | the control plane's write (internal API) |

### Sources

Limits and denies come from the operator's own rows plus the configured
`limits.Source` implementations:

| Source | Where | Status |
|--------|-------|--------|
| none | every self-hosted install (default) | shipped |
| control plane | rows of origin `control_plane`, written through the [internal API](#internal-entitlements-api) of a hosted service | shipped (enabled only with the internal API) |
| signed limits file | see "Future: offline signed limits" | design only |

For a key, the **operator's** limit wins over a source's. A deny from any of
them denies. Rows are stored per organization and origin in `tenant_limits`
and `tenant_feature_denies`; a source never sees or changes another origin's
rows.

### Temporary limits

A limit with an end date keeps the limit an administrator had set before it, in
the same row ([spec](../specs/temporary-limits.md)). `limits.Limit.At` decides
what applies at a time and `entitlement.Service` asks it for every check, so
the earlier limit applies again from the end date with no job.

- A second temporary limit keeps the same earlier limit. Removing a temporary
  limit early puts the earlier one back. A limit without an end date replaces both.
- `limit_after` names the limit for afterwards instead (-1: unlimited).
- Nothing set before: a source's limit applies again, otherwise none.
- The trigger `keep_previous_tenant_limit` keeps it, so a server of the version
  before keeps it too while an update runs. If that server removes a temporary
  limit, the earlier limit goes with it.
- Temporary limits stored before this was kept have lost the earlier limit, and
  after their end date no administrator's limit applies.
  `GET /api/v1/admin/limits/without-previous` lists them (the first 500, with the
  total), and `limit_after_unknown` marks them in the organization's limits. Set
  a limit without an end date, or with `limit_after`, to settle one.

### Over-limit behaviour (one rule)

`limits.AllowAddition(limit, used, delta)` is the only over-limit rule:

- A limit refuses **new additions** only. Lowering it (by the operator, the
  control plane or, later, a license) never deletes, disables or signs out
  anything, and never stops work already running. The organization is flagged
  `over_limit` and additions of that kind are refused until usage is under
  the limit again.
- A feature that becomes denied keeps **read access for 30 days**
  (`limits.GracePeriod`): reads and export work, writes are refused, its jobs
  stop. Then it is off. Its data is kept. Every way to lose a feature goes
  through the same hook (`withGrace` in the service).

```
403 LIMIT_REACHED
The limit is 5 seats; 7 are in use. Remove some, or ask your administrator for more.
```

## Limit keys

| Key | What it counts |
|-----|----------------|
| `seats` | members who are not offboarded (a suspended member, or a sign-up awaiting approval, holds a seat) |
| `assets` | assets not deleted and not archived |
| `sensors` | the organization's own sensors that are not revoked (platform sensors never count) |
| `api_keys` | active API keys |
| `ci_trusts` | CI trust configurations |
| `sso_connections` | the organization's single sign-on connections: its SAML configuration (at most one) plus its OIDC identity providers. Only creating another one is refused (console create, a pending change's submission and its approval). Changing or deleting a connection, signing in through one and requiring SSO are never limited, so lowering the limit below the count locks nobody out; without a limit source (self-managed Community) it is unlimited |
| `invites_per_day` | invitations created in the last 24 hours |
| `open_invitations` | invitations waiting for an answer (not accepted, revoked or expired). Without a limit the default of 500 applies, so set a value to raise or lower it |
| `platform_scans_per_day` | scans started on shared sensors since 00:00 UTC (one per run, however many chunks); enforced when a scan is triggered: an explicit shared-sensor scan over it is refused, `auto` stays on the organization's own sensors, an unreadable limit refuses (RFC-100 §10) |
| `platform_scans_concurrent` | shared-sensor jobs queued or running at once; enforced by the shared claim path (RFC-100 S5, not built yet) |
| `findings` | the organization's findings (a new fingerprint; a re-sighting counts nothing) |
| `lifecycle_sub_statuses` | the organization's finding sub-statuses that are not archived ([RFC-110](../rfcs/RFC-110-tenant-lifecycles.md)) |
| `lifecycle_schemes` | its finding lifecycle schemes that are not archived |
| `storage_mb` | MiB of uploaded files (evidence, attachments) the organization holds; without it the platform's default storage quota applies (Console > Settings > Limits, else `STORAGE_TENANT_QUOTA_MB`; 0 means no quota) |
| `orgs_per_user` | organizations one person owns, checked when they create one themselves; an instance setting (self-service defaults), never per organization |
| `dashboard_refresh_floor_minutes` | a **floor**, not a cap: the shortest refresh cadence, in minutes, the organization's dashboards may use ([dashboards](dashboards.md)); nothing is counted against it; without it the installation's base floor of 5 minutes applies. A schedule shorter than the floor is refused when it is saved |
| `content_sources` | the organization's own [rule sources](content-sources.md) that the platform fetches (storage `mirror` or `proxy`; platform sources and tenant-hosted sources never count); checked when a source is created. The number of rules is never limited |
| `content_storage_mb` | MiB of the organization's rule source snapshots the platform holds (tenant-hosted sources hold none); checked when a sync stores a new snapshot (a refused sync keeps the last promoted snapshot running). Snapshot bytes also count inside the 2 GiB content pack byte quota that uploads share |
| `content_sync_floor_minutes` | a **floor**: the shortest sync interval of the organization's rule sources; the installation's floor of 5 minutes always applies. A shorter schedule is refused when it is saved |
| `content_snapshot_max_mb` | a **per-item cap**, nothing counted: the largest rule source snapshot, checked at sync and Test |

`-1` means unlimited, the default of every key.

### Named features

Deniable features are the non-core top-level modules (by module id) plus
the named features below module level, each checked with `Allowed` at its
own seam. Core modules can never be denied.

The named features are the deniable features below module level. Security
controls (MFA, passkeys, session policy, audit, break-glass, SSO sign-in and
its enforcement) are never features: they are on everywhere, and a limit may
only cap how many SSO connections exist (`sso_connections`). Like every feature, these are allowed
unless the operator or a source (the hosted control plane) denies them, so a
self-managed instance keeps all of them; the hosted service's control plane
decides which organizations get them.

| Feature | Seam (refused when denied) | After a downgrade |
|---|---|---|
| `scim` | minting a SCIM token (`TokenService.Mint`) and the SCIM API (`middleware.SCIMFeatureGate`, after the token is authenticated) | existing tokens keep working during the grace (`Usable`), then 403; no new token. Deprovisioning is never gated: a user DELETE, and a PUT or PATCH that sets `active:false`, still work when the feature is off or the limits cannot be read (the handler refuses `active:true` then), so a disabled feature never keeps a leaver's access |
| `sso.group_links` | changing SCIM group to role mappings (`GroupService.SetRoleMappings`) | existing mappings keep applying |
| `active_scanning` | sending active or intrusive probes (tier above passive) from any sensor, the platform's shared ones or the organization's own: refused at scan create, run and update (`ACTIVE_SCANNING_NOT_ENTITLED`) and at every dispatch (re-check at claim, grant gate); see "Passive only" below | queued active jobs fail with `ACTIVE_SCANNING_NOT_ENTITLED` or wait with a withheld reason; passive work (certificate logs, passive DNS, registration data, intel matching, imports) keeps running |
| `ldap` | reserved: there is no LDAP sign-in yet | — |
| `content_sources.webhook` | setting a rule source's webhook secret (`contentsource.Service.RotateWebhookSecret`); webhook calls check `Usable` | calls keep queuing syncs during the grace, then they are refused; scheduled syncs go on |
| `content_sources.review_policy` | switching a rule source to the review promotion policy (create, update) | sources already on review keep it |
| `content_sources.private_git` | a rule source whose host resolves into a private range the installation allows (create, update, Test); syncs check `Usable` | syncs keep running during the grace, then fail; the last promoted snapshot keeps running |

`Usable(tenant, feature)` answers "may it keep running": allowed, or denied
less than the grace period ago. The grace of a named feature is a row in
`tenant_module_grace` like a module's (the key is a module id or a named
feature). A refused change answers
`403 FEATURE_NOT_INCLUDED`, or `503` when the limits could not be read; every
seam fails closed.

### Passive only (active scanning)

An organization whose entitlements deny `active_scanning` runs passive work
only (tier 0). The server enforces it, a hidden control is not enough:

- **Dispatch.** Every path that hands a command to a sensor (the poll, the
  claim by id, the claim-N poll and the shared sensors' claim) re-checks the
  command (`command.Service.recheck`). The tier is computed on the server
  from the stored dispatch record and the command type and tool
  (`sensor.CommandTierFor`), never read from a request or a payload field.
  Above tier 0 the job fails with `ACTIVE_SCANNING_NOT_ENTITLED`. The
  sensor-side gate adds the tier the sensor's own tool contract gives the
  job (a contract only raises it) and withholds the command with the rule
  `active_scanning`. The lookup is by the command's own organization id.
- **Create and run.** Scan create, update and trigger refuse a scan whose
  tier (its intensity, or the tier of its tools when higher) is above
  passive with `ACTIVE_SCANNING_NOT_ENTITLED`, in addition to the dispatch
  check.
- **Failure mode.** A lookup that cannot be read refuses tier above 0 (the job
  stays queued and is retried at the next poll); tier 0 is never affected.
- **Console.** `GET /api/v1/scans/capabilities` (`scans:read`, the
  organization from the credential) answers `{"active_scanning": bool}`, so
  the scan wizard offers a passive-only organization Passive intensity only
  (and with it only passive tools and workflows), with one line saying the
  organization runs passive scans only and no plan or upgrade text. It is
  advice: the checks above still decide. A failed lookup answers 500 and
  the console then hides nothing.

### Counting usage

Usage is read in one query over the cheap counts. Findings are the largest
table, so they are counted (a second query) **only while a findings limit
applies**; otherwise the `findings` row is `uncounted`. `Check` and
`Headroom` of an unlimited key count nothing.

## Self-service organizations

An organization a person creates themselves (create-first-team,
`POST /api/v1/tenants`) starts with the instance's **self-service default
limits** (`platform_settings` `self_service_default_limits`), written in the
same transaction as the organization. **Empty by default: no limits.** The
same setting holds `orgs_per_user`. Organizations created by the platform
(bootstrap-admin, the console, an approved access request) start with none.
Changing the defaults does not change existing organizations.

**Self-service sign-up requires starting limits.** A public sign-up must
never hand out unlimited organizations by accident, so while sign-up is
`self_service` (`TENANT_CREATION_MODE`, or the console sign-up policy):

- the API refuses to start, and the console refuses to switch sign-up to
  self-service (409), unless starting limits are configured;
- configured means one of: a saved console setting (Settings > Limits, even an
  empty one), `SELF_SERVICE_START_LIMITS` (a JSON object of limits, or
  `unlimited` for an explicit choice of none), or the internal entitlements
  API of a hosted service (its control plane sets them);
- the console setting wins over the environment value.

An `admin_only` installation (the default) needs none of this.

**Rule source keys.** `content_sources`, `content_storage_mb`,
`content_sync_floor_minutes` and `content_snapshot_max_mb` are valid keys of
the starting limits (for example `SELF_SERVICE_START_LIMITS='{"content_sources":5,"content_storage_mb":500,"content_sync_floor_minutes":60}'`),
so a hosted service caps rule sources from the first minute, before its
control plane writes the organization's own rows. The core itself ships no
values: without a row (or a starting limit) a key is unlimited. Two safety
floors apply on every installation: the shortest sync interval is 5 minutes,
and rule source fetches are bounded per server process (see
[rule sources](content-sources.md)).

## Enforcement

The check sits at the **insert** (`internal/infra/postgres/limits_check.go`),
so every path that adds a row passes it, whatever the caller:

| Insert | Key | Paths it covers |
|--------|-----|-----------------|
| `TenantRepository.CreateMembership`, `AcceptInvitationTx` | `seats` | invitation accept (both endpoints), SSO and federated JIT, SCIM create, administrator-created users, direct adds |
| `TenantRepository.CreateInvitation` | `invites_per_day`, `open_invitations` | invitation create |
| `AssetRepository.Create` | `assets` | asset create, discovery that creates one asset |
| `AssetRepository.UpsertBatch` | `assets` (only the batch's assets that do not exist yet) | ingest: the existing assets of a batch are always updated; new ones are stored in report order up to the room left, the rest is refused with its findings (`over_limit`). Such a report never counts as complete, so it closes nothing and marks nothing as gone. A limit that cannot be read stops the batch and the report is retried |
| `SensorRepository.Create` | `sensors` (not platform sensors) | sensor create, bootstrap registration |
| `SensorPairingRepository.Approve` (new sensor, not a re-pair) | `sensors` | sensor pairing |
| `APIKeyRepository.Create` | `api_keys` | API key create |
| `CIRunRepository.CreateTrustConfig` | `ci_trusts` | CI trust create |
| `SSOService.CreateProvider`, `SAMLService.BuildConfig` (only when the organization has no SAML configuration yet), `SSOChangeService` submit and approval of a create | `sso_connections` | OIDC provider create, first SAML configuration |
| `findinglifecycle.Service.CreateSubStatus`, `CreateScheme` | `lifecycle_sub_statuses`, `lifecycle_schemes` | finding lifecycle catalog |
| `contentsource.Service.Create` | `content_sources` | rule source create (platform sources never count) |
| `contentsource.Service` sync (new snapshot) | `content_storage_mb`, `content_snapshot_max_mb` | scheduled, requested and webhook syncs; Test checks the per-item cap |
| `AttachmentService.Upload` (through `storagequota.Service.QuotaBytes`) | `storage_mb`, else the platform default storage quota | file and evidence uploads; an unreadable quota refuses the upload |
| `FindingRepository.Create`, `CreateInTx` | `findings` | manual finding create, finding import, pentest findings |
| `FindingRepository.CreateBatchWithResult` | `findings` (only the batch's fingerprints the organization does not have yet) | ingest: new findings are admitted in report order up to the headroom; **each one over it is refused on its own** (a per-item error: v1 `errors`, v2 `finding_not_stored` item error), while the report's assets, the other findings and every re-sighting of an existing finding are still stored. The report is not failed or retried. When the limit cannot be read, every new finding of the batch is refused the same way (fail-closed). |

Not checked: the first owner of an organization (its creation, and the
console's first-owner account), and re-activating an existing row.

Answers: 403 `LIMIT_REACHED` with the message above on the management API;
SCIM answers 403 with the message as `detail`; an SSO sign-up into an
organization with no free seat answers 403 `LIMIT_REACHED` "This organization
has no free seat for you" (no usage numbers, the person is not a member yet).
Every refusal increments `openctem_limit_refusals_total{key}`.

The check reads usage before the insert, outside its transaction, so two
concurrent additions at limit-1 can both pass. The limit is a capacity cap,
not a security boundary; that overshoot is accepted. One path is exact: people
who enter through an organization's sign-in for the first time take a seat one
after the other (`TenantRepository.Admit` counts again under a lock), so two of
them never share the last seat.

## Who changes what

| Endpoint | Who |
|----------|-----|
| `GET /api/v1/admin/settings/limits` | any administrator (self-service defaults and the configured sources) |
| `PUT /api/v1/admin/settings/limits` | **super_admin** + a fresh authenticator code; version read (409 when stale); audited **critical** |
| `GET /api/v1/admin/tenants/{id}/limits` | any administrator (limits with origin, reason, end date and the limit after it, usage, denies) |
| `GET /api/v1/admin/limits/without-previous` | any administrator (temporary limits, of every organization, whose earlier limit is not known) |
| `PUT/DELETE /api/v1/admin/tenants/{id}/limits/{key}` | **ops_admin+**, audited high (value, reason, optional end date and `limit_after`), and in the [organization's own log](platform-console.md#what-the-organization-sees) |
| `GET /api/v1/admin/tenants/{id}/modules` | any administrator |
| `PUT/DELETE /api/v1/admin/tenants/{id}/modules/{module}/deny` | **ops_admin+** + reason + a fresh authenticator code, audited high, and in the organization's own log |
| `GET /api/v1/organization/limits` | the organization's owners and admins: only the limits that apply, with their end date and the limit after it, and the unavailable features, without operator notes; `applies: false` when nothing applies |

A hosted service can set `ACCOUNT_PORTAL_URL` (an absolute https URL): when a limit or deny applies, `GET /api/v1/organization/limits` returns it as `account_portal_url` and Usage and limits links to it. Unset (the default) there is no link anywhere.

The operator can only edit rows of origin `operator`. Rows of origin
`control_plane` are shown in the console as set by the service operator.

## Internal entitlements API

A hosted service runs a private control plane that decides each
organization's limits. It talks to the core only through this API. A
self-hosted install leaves it off (the default) and never needs it.

**Transport and trust**

- A separate listener, `INTERNAL_API_ADDR` (empty: off). Expose it on a
  private network only, never through the public gateway. The address must be a
  loopback or private IP (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `fc00::/7`): every-interface, public and link-local addresses and hostnames
  are refused at start unless `INTERNAL_API_ALLOW_ALL_INTERFACES=true` (for a
  container network with no published port).
- mTLS, TLS 1.3 only: a client certificate chaining to
  `INTERNAL_API_CLIENT_CA` is required in the handshake.
- Plus `Authorization: Bearer <token>` on every request: `EdDSA` (Ed25519)
  signed by a key in `INTERNAL_API_JWT_PUBLIC_KEYS` (two during rotation),
  `iss` = `INTERNAL_API_JWT_ISSUER`, `aud` = `openctem-core`, lifetime at most
  5 minutes, not issued in the future, a single-use `jti` (remembered in
  Redis so every replica refuses a replay; the API does not start without
  Redis), a `sub` naming the calling service, and `scope`
  with `limits:write`, `orgs:provision` or `usage:read`.
- Any failure answers 401 with no detail (the reason is logged). A missing
  scope is 403. 20 requests a second per calling service. Bodies are capped
  at 64 KiB and unknown JSON fields are refused.
- Every write is in the platform audit log as actor `control-plane`, with the
  `sub`, the `jti` and the reason. Idle policy changes also go to the
  organization's own log.
- Least privilege: there is no endpoint for findings, assets, members or
  any other organization content. Usage is aggregate counts, and
  provisioning returns ids only (never a set-password link).
- Turning the API on also turns on the control-plane source. Without it,
  rows of origin `control_plane` are ignored.

**Endpoints** (base `/internal/v1`)

| Endpoint | Scope | Does |
|----------|-------|------|
| `GET /catalog` | any | the limit keys and deniable features |
| `PUT /organizations/{id}/entitlements` `{limits, denied_features, reason}` | `limits:write` | replaces every control-plane limit and deny of the organization in one transaction; newly denied modules start the read-only grace |
| `PUT /organizations/{id}/idle-policy` `{enabled, reason}` | `limits:write` | turns the idle policy on or off |
| `PUT /self-service-limits` `{limits, reason}` | `limits:write` | replaces the self-service default limits (and `orgs_per_user`), so organizations people create themselves start with them |
| `POST /organizations` `{name, slug, owner_email, owner_name?, limits, denied_features, idle_policy, reason}` | `orgs:provision` | creates the organization, its owner (a new account that gets the set-password email), and the limits, denies and idle policy in the same transaction; 409 `CONFLICT` when the slug is taken; 409 `OWNER_ACCOUNT_EXISTS` when the email already has an account (nobody becomes an owner on someone else's request: that person signs in and creates the organization, which starts with the self-service limits) |
| `GET /organizations/{id}/usage[?include=findings]` | `usage:read` | aggregate counts |
| `GET /usage?after=<id>&limit=<1..500>` | `usage:read` | every organization in id order with `created_at` and its counts; `next` pages |

The control plane can only set limits, set denies and turn on the idle
policy. Every one of these blocks additions or makes data read-only: nothing
it can call deletes an organization or its data.

## Grants: off unless granted (seam only in the open core)

A self-hosted install gets every feature of this build, and nothing here
changes that. Things that are off unless granted are a separate answer, with no change
to any check of the sections above:

- The core defines the answer's shape (`pkg/domain/limits/grants.go`:
  `GrantKey`, `GrantStatus`, `Grant`, `Notice`, `GrantProvider`) and asks it
  only through `entitlement.Service.Addon` / `RequireAddon` (403
  `ADDON_NOT_LICENSED` or `ADDON_LICENSE_EXPIRED`) and `Notices` (banners for
  platform administrators). A grant never yields a limit or a deny.
- The default build registers no provider: every grant is `none`, there are
  no notices, and no feature, limit or security control of the default build
  depends on a grant. A provider error fails closed for grants only.
- A build's extension may register one provider through the public extension
  API; the provider, its grant keys and its source (a signed file, or
  a managed service's control plane) live in that extension
  ([extensions](../development/extensions.md),
  [RFC-145](../rfcs/RFC-145-grants-and-grant-providers.md), which
  lists the guarantees every provider keeps). A control plane keeps writing
  limits and denies for a hosted service; a grant never replaces them.

## Code map

- `pkg/domain/limits`: keys, `Limits`, `Limit`, `FeatureDeny`, origins,
  `Source`, `NoneSource`, `AllowAddition`, `ErrLimitReached`, `GracePeriod`.
- `internal/app/entitlement`: the service (`service.go`), feature denies and
  grace (`features.go`), the control-plane source and write (`sources.go`),
  the grant seam (`grants.go`).
- `internal/infra/postgres/limits_repository.go`: storage and usage counts,
  every query scoped by `tenant_id`; `limits_check.go`: the insert seam.
- `internal/infra/http/handler/limits_handler.go`: console and organization
  endpoints; `WriteLimitError` (403 `LIMIT_REACHED`).
- `internal/infra/http/internalapi`: the internal API (token verifier,
  replay cache, listener and endpoints); `internal/server/internal_api.go` wires
  it.
- Migration `per_organization_limits` (002890): moved every organization's
  earlier limits and excluded modules to operator rows, then dropped the old
  tables.

Modules and their grace are described in [modules.md](modules.md) and
[RFC-064](../rfcs/RFC-064-modules-entitlements-preferences.md); the idle
policy (off by default) in [idle-workspaces.md](idle-workspaces.md).
