# Security overview and audit log export

Two read features for organization owners and administrators: a security
overview (what to fix first) and a download of the audit log.

Status: shipped. Key files: `internal/app/securityoverview/service.go`,
`internal/infra/postgres/security_overview_repository.go`,
`internal/infra/http/handler/security_overview_handler.go`,
`internal/app/audit/export.go`, `internal/infra/http/handler/audit_export_handler.go`.

## Security overview

`GET /api/v1/organization/security-overview` on the token-tenant chain, gated by
`RequireAdmin` and `settings:read`. The organization comes from the credential
only. It is computed on every request (a few tenant-scoped counts, no cache) and
sent with `Cache-Control: no-store`.

The server returns no human text. Each check has an `id`, a `group`, a `status`
(`pass`, `warn`, `risk`, `info`), an optional `count` and a console `link`; the
web console renders the title and explanation from its dictionaries by check id
(`securityOverview.check.<id>.title` and `.desc`), so every language shows the
same overview.

The links name the settings pages the API has always stored. In the web console `/settings/authentication`
and `/settings/domains` redirect permanently to Settings › Sign-in, which opens the tab that holds the
linked setting.

| Check id | Rule | Link |
| --- | --- | --- |
| `sign_in.mfa_admins_required` | two-factor required for everyone or for owners and administrators: pass, else risk | `/settings/authentication#two-factor` |
| `sign_in.admins_without_mfa` | active owners and administrators with a local account and no second factor (single sign-on accounts are covered by their identity provider): none pass, else risk | `/settings/members` |
| `sign_in.email_verification` | mode `never`: warn, else pass | `/settings/authentication#email-verification` |
| `sign_in.ip_allowlist` | configured: pass, empty: info | `/settings/authentication#ip-allowlist` |
| `people.dormant_members` | active people (not service accounts) who last signed in over 90 days ago, or never signed in and joined over 30 days ago: warn | `/settings/members` |
| `people.join_requests` | pending, unexpired join requests: warn | `/settings/members` |
| `credentials.api_keys_expiring` | active keys expiring within 14 days: warn | `/settings/api-keys` |
| `credentials.api_keys_unused` | active, unexpired keys never used and created over 30 days ago, or last used over 90 days ago: warn | `/settings/api-keys` |
| `credentials.scim_tokens_unused` | active tokens unused (same windows): warn; no active token: info | `/settings/scim` |
| `scanning.sensor_opt_ins` | out-of-band callbacks or custom templates allowed for sensors: warn | `/settings/scanning/sensor-safety#opt-ins` |
| `scanning.private_target_policy` | sensors without a local policy may take private targets: info | `/settings/scanning/sensor-safety#private-targets` |
| `organization.verified_domain` | at least one verified SSO domain: pass, else info | `/settings/domains` |
| `organization.support_access` | an active support grant: warn | `/settings/support-access` |

A source that is not wired (settings or counts) omits its checks instead of
failing the response.

### Score

`score = round(100 * (1 - penalty / maxPenalty))`. A failing check weighs 3 when
it is a risk-class check (`sign_in.mfa_admins_required`,
`sign_in.admins_without_mfa`) and 1 otherwise; a failed check adds its weight to
`penalty`, and every scored check (passing or failing) adds its weight to
`maxPenalty`. `info` checks are in neither. No scored check gives 100.

### Tenant isolation

Every count is one query with `WHERE tenant_id = $1` on each table; the
Postgres test `TestSecurityOverviewCounts_WindowsAndTenantIsolation` proves
another tenant's rows never count and pins the 89 and 91 day edges.

### Tightening switches

Every rule that blocks work by policy is off by default; an organization that
needs it tighter turns it on (owner decision 2026-12-17, research note 549).
The overview's `switches` list is the one place that shows each such switch
(`internal/app/securityoverview/switches.go`): id, group, the value in force
(`state`), whether it is tighter than the default (`tightened`), the last
audited change of the setting it lives in (`changed_by`, `changed_at`, read
from `audit_logs` per action, tenant-scoped) and the console page that changes
it (`link`). Switches: false-positive and risk acceptance levels, closing mode,
critical auto-close, proof needed to close, retest closes, version matching, scan approval, review
before inventory, CI scope proof, custom templates, local policy for private
targets, sensor results without a command, AI assistant scopes, API key
lifetime, SSO join approval, end of external access, a second person for
high-risk automations and AI knowledge, re-verification of sensitive actions. Switches are informational: they never change the score.
The overview shows what is in force, not only what is stored: when the platform
administrator enforces a scan approval mode, the switch carries that mode and
`source: "platform"` (no last change of the organization is named, the console
says "Set by the platform"), and the two-factor check applies the platform's
two-factor floor. A mode that cannot be read fails the request instead of
reading as off.
Security floors (authentication, permissions, isolation, signatures) are not
switches. The console lists them under "Rules you can tighten" on Settings >
Security overview.

## Audit log export

`GET /api/v1/audit-logs/export?format=csv|jsonl` has the gate of the list
(`audit:read`, plus the list's full-data-access rule) and the filters of the
list (`actor_id`, `action`, `resource_type`, `resource_id`, `result`, `severity`,
`request_id`, `since`, `until`, `search`, `exclude_system`), parsed by the same
function. Paging and sort are ignored: rows stream newest first, in keyset pages
of 500, without loading the result in memory.

- Cap: 50,000 rows (`MaxExportRows`). Before the first byte the handler probes
  whether more rows match; if so it sets `X-Export-Truncated: true`. JSON lines
  end with `{"truncated":true}` in that case.
- Columns: `time` (RFC 3339 UTC), `action`, `severity`, `result`, `actor_id`,
  `actor_email`, `resource_type`, `resource_id`, `resource_name`, `ip`,
  `request_id`, `changes`, `message`, `metadata`, `actor_name`. In CSV `changes` and `metadata`
  are JSON strings; in JSON lines they are JSON values. `actor_email` is the
  address stored on the row, or, for a row written with only the actor's id, the
  address of that user at read time (the list, the detail and the export all
  name who acted; only a row with no actor id reads as the system).
- An entry of a platform administrator says `platform-admin` in `actor_email`, and
  `actor_id` and `ip` are empty, for old entries too. `actor_name` is filled in only
  for a support session, whose administrator an owner chose. A program that collects
  the export or reads the API gets the same
  ([spec](../specs/organization-log-names-no-administrator.md)).
- CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a
  leading apostrophe (the one rule all CSV exports use).
- File name: `audit-log-<organization>-<UTC time>.<csv|jsonl>`, as an attachment.
- Limits: one export at a time per person, and the tenant's heavy-read cap.
- Audit: every export writes an `audit_log.exported` event (medium severity)
  after the stream, with the format, the names of the filters used (never their
  values), the row count and whether it was truncated or ended early.
- Isolation: the repository refuses a filter without a tenant; system rows
  (no tenant) are never exported.

## Audit entries for scans

Every request that changes a scan writes an entry that names the person, one
per scan for a bulk action: `scan_config.created`, `.updated` (also for "Save
as scan"), `.deleted`, `.activated`, `.paused`, `.disabled`, `.triggered`,
`.imported` and `.owner_taken`. A target refused on the way is recorded as
`scan.target_refused`, with the same person. The scan service takes the person
from the request context (`auditCtx` in the scan handler);
`TestScanRoutes_EveryChangeNamesThePerson_DB` reads the routes from the router
and fails for a writing route without such an entry. Entries of scheduled runs,
retries and coverage have no person: the platform starts them.

## Audit entries for destructive deletes

A delete that removes a tenant object records one audit entry per deleted
object, after the delete succeeded: the actor, the caller's tenant (from the
authenticated context), and the object's stored name (loaded in that tenant,
never taken from the request). A refused or failed delete records nothing; a
bulk delete records one entry per item it deleted.

| Delete | Action | Resource type | Severity |
|---|---|---|---|
| Asset group (single and bulk) | `asset_group.deleted` | `asset_group` | medium |
| Business unit | `business_unit.deleted` | `business_unit` | medium |
| Business service | `business_service.deleted` | `business_service` | medium |
| Attacker profile | `attacker_profile.deleted` | `attacker_profile` | medium |
| Pentest finding template | `pentest_template.deleted` | `pentest_template` | medium |
| Asset relationship (name is "source -> type -> target") | `asset_relationship.deleted` | `asset_relationship` | low |
| Duplicate-asset merge approval, per merged asset (metadata: kept asset, review) | `asset.duplicate_merged` | `asset` | high |

Relationship writes are recorded too, because attack paths and exposure
chains are computed from these edges: `asset_relationship.created` (one entry
per relationship, the single and the batch create, name "source -> type ->
target"), `asset_relationship.updated`, and `asset_relationship.approved` (one
entry per approval of relationship suggestions, with the number of
relationships it created), and the other decisions on suggestions:
`asset_relationship.suggestion_dismissed`,
`asset_relationship.suggestion_updated` (the type before and after) and
`asset_relationship.suggestions_generated` (the number made). All low
severity, after the write succeeded.

Creating and changing an asset group is recorded with the person and the
values before and after (name, description, environment, criticality, business
unit, owner, tags): `asset_group.created` (low) and `asset_group.updated`
(medium), one entry per group for a bulk change. Adding and taking out members
is `asset_group.updated` with the ids asked for (at most 50 listed) and their
number. The owner's e-mail address is not copied, only that it changed.

## Business units and services

A business unit's or service's criticality reaches every asset linked to it
(effective criticality is the highest of the asset, its units with their
parents, and its services), and so the priority class of the assets'
findings.

- Changing a criticality, a unit's parent, or the assets linked (add, remove,
  link, unlink; also through the unit of an asset group), and deleting a
  service or an asset group that has a unit, need `ctem:priority_rules:write` in
  addition to the area's write permission: owners, administrators and the
  program lead role. Members keep creating units and services and editing
  names, descriptions and owners. A change that keeps the stored criticality
  needs nothing more.
- Lowering a criticality needs a reason (at most 1000 characters; 400
  without one).
- A restricted caller changes a unit's criticality or parent only when every
  asset of the unit is in their data scope (403 otherwise), as for services.
- Audited after the write succeeded, with the values before and after:
  `business_unit.created|updated|asset_added|asset_removed` and
  `business_service.created|updated|asset_linked|asset_unlinked`. An update
  that lowers the criticality is High severity and carries the reason and
  `criticality_lowered` in metadata. The owner e-mail is never recorded.

Template sources, finding comments and the other objects listed in the audit
action catalog (`pkg/domain/audit`) were already audited. Bulk asset-group
delete takes at most 100 ids.

A link carries the setting's anchor (`#two-factor`), so the web opens the page
at that setting and outlines it.

## Service accounts and the keys minted for them

A service account is an organization-owned identity (a `users` row of kind `service`) that never signs in and acts only through `oct_` API keys. A key carries at most what the account holds, and the account never holds an owner or administrator role or full data access, directly or through a team.

Its roles and teams are changed in its drawer (**Settings, Service accounts**), on the routes that change them for people: `team:roles:assign` for roles, `team:groups:members` for teams, and nobody gives a right they do not hold. Besides custom roles it may take the built-in `viewer` and `fixer` (authorization-matrix.md, "One authority for the team role"). A role taken away stops counting for its keys at once. The account of an AI agent is only shown there.

A service-account key also answers to the person who minted it (`api_keys.created_by`). On every request the key is refused (the same "not found" every other failure gives) unless that person is still an active member of the key's organization, with an active account, and holds `service_accounts:manage` now: as an owner or administrator, through a direct role, or through a role bound to an active team they belong to with an unexpired membership. The check reads the role tables directly, not the permission cache, because a team membership ends by the clock and no cache invalidation can signal that. Whatever took the permission away is covered: role removed, role permissions edited, removed from a team, role unbound from a team, team switched off, team membership expired, demotion, suspension, offboarding, removal.

- It fails closed: any lookup error, or a key with no recorded creator, refuses the key. The log line `api key rejected: service-account key creator check failed` carries a distinct reason (`creator_missing`, `creator_not_active_member`, `creator_lost_service_accounts_manage`, `creator_lookup_failed`) and never a secret.
- Role changes, demotion, suspension and offboarding also revoke the keys at once; a sweep (`service-key-creator`, exclusive lease, every five minutes) marks the rest revoked, so the member access report shows them. Keys of a person (not a service account) are not affected.
- The triggers that refuse a full-data role for a service account lock the role row (`FOR SHARE`), so enabling full data on a role cannot race with granting that role to a service account.

For the public docs site (openctemio/docs, service accounts page): a service-account key stops working as soon as the person who created it no longer holds Manage service accounts in the organization, by any route (role or team change, suspension, removal). Create keys with an account that will stay; recreate a key after the owner changes.
