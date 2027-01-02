# Authorization Matrix

This document describes the complete authorization model for the OpenCTEM API.

## Overview

The system uses a **two-layer authorization model**:

1. **Permission-based Authorization**: Fine-grained permissions (`resource:action`) embedded in JWT tokens
2. **Role-based Authorization**: Team roles (owner, admin, member, viewer) for team management

## Authorization Models

### Permission-based (JWT Claims)

Permissions are included in the access token and checked using `middleware.Require()`.

**The canonical permission list is code, not this document.** The single source
of truth is `permission.AllPermissions()` in
`pkg/domain/permission/permission.go`; `permission.IsValid()` /
`ParsePermission()` validate against it. As of this writing it defines
**167 permissions**, grouped by module. Rather than hand-mirror all 167 (which
would drift), the table below lists the module groups and the count each
contributes — derive the exact strings from `AllPermissions()`.

| Module group | Count | Example permissions |
|--------------|-------|---------------------|
| Core (dashboard, audit, settings) | 6 | `dashboard:read`, `dashboards:org:view`, `dashboards:org:manage`, `audit:read`, `settings:read/write` |
| Assets | 11 | `assets:read/write/delete/import/export`, `asset_groups:*`, `components:*` |
| Findings | 31 | `findings:read/write/delete/assign/triage/status/export/approve/fix_apply/verify`, `exposures:*`, `suppressions:*`, `vulnerabilities:*`, `credentials:*`, `remediation:*`, `policies:*` |
| Automations | 3 | `automations:read`, `automations:write` (drafts, preview, validate, manual runs), `automations:publish` (go live, approve, roll back, mode, on/off, delete; RFC-125) |
| Scans | 23 | `scans:read/write/delete/execute`, `scans:windows:manage`, `scans:windows:override`, `scan_profiles:*`, `sources:*`, `tools:*`, `tenant_tools:*`, `scanner_templates:*`, `secret_store:*` |
| Sensors | 17 | `sensors:read/write/delete`, `sensors:commands:read/write/delete`, `sensors:zones:read/write/delete`, `sensors:egress:read/write/delete` (proxy pools), `sensors:pair`, `sensors:approve`, `sensors:grant:narrow/widen`, `sensors:revoke` (RFC-052) |
| Team | 20 | `team:*`, `members:*`, `groups:*`, `roles:*`, `assignment_rules:*` |
| Integrations | 18 | `integrations:read/manage`, `scm_connections:*`, `notifications:*`, `webhooks:*`, `api_keys:*`, `pipelines:*` |
| Settings (billing, SLA) | 6 | `billing:read/write/manage`, `sla:read/write/delete` |
| Attack Surface | 4 | `scope:read/write/delete`, `scope:exclusions:approve` |
| Validation (legacy) | 4 | `validation:read/write`, `pentest:read/write` |
| Pentest (granular) | 12 | `pentest:campaigns:*`, `pentest:findings:*`, `pentest:retests:*`, `pentest:templates:*`, `pentest:reports:write`, `pentest:checklists:manage` (RFC-087) |
| Compliance | 7 | `compliance_frameworks:*`, `compliance_assessments:*`, `compliance_mappings:*`, `compliance_reports:read` |
| Reports | 3 | `reports:read/write`, `reports:manage` |
| Content catalog | 3 | `content:read`, `content:install`, `content:publish` (RFC-099) |
| Threat Intel | 2 | `threat_intel:read/write` |
| AI Triage | 2 | `ai:runs:read`, `ai:work:assign` |
| CTEM (RFC-004/005) | 12 | `ctem_cycles:*`, `attacker_profiles:*`, `business_services:*`, `compensating_controls:*`, `priority_rules:*`, `verification_checklists:*` |

> **Compensating controls.** An effective control lowers the risk score of every asset it covers (and, until the organization's end date under the old rule, finding priority and SLA), so `ctem:compensating_controls:write` (create, update, delete, record a test, link assets or findings) is held by owners, admins and roles granted it explicitly (the program-lead template); the built-in Member role reads controls only (migration `002950`). Every write is audited (High; findings links Medium).
| **Total** | **166** | |

> There is **no `projects` module**. OpenCTEM has no `projects:*` permissions and
> no `/api/v1/projects/*` routes; the resource hierarchy is
> tenant → assets/components/findings. (This doc previously listed a phantom
> projects module — removed.)

### Role-based (Team Context)

Team roles are used for team management operations:

| Role | Level | Description |
|------|-------|-------------|
| `owner` | 4 | Team owner - full control, can delete team |
| `admin` | 3 | Team admin - manage members, invitations, settings |
| `member` | 2 | Team member - create/edit resources, but not the business unit of an asset group (`ctem:priority_rules:write`) |
| `viewer` | 1 | Team viewer - read-only access |

### Editing a custom role

A custom role cannot take the name of a built-in role, in English or
Vietnamese, whatever the letter case (`ROLE_NAME_RESERVED`), nor its key. A role
that already has such a name keeps it and can still be edited.

`PUT /api/v1/roles/{id}` is held to the delegation ceiling on **both** sides:

- The editor must hold every permission the role carries **now** and every one
  it will carry afterwards (and full data access when either side has it). A
  delegated role manager can neither add a permission they lack nor strip one
  they lack, so they cannot sabotage a "risk approver" role they could never
  grant. Owners pass; delete, grant and revoke apply the same rule.
- A change that makes the role gain a privileged permission, an approval-type
  permission (any `*:approve`) or organization-wide data grade needs the
  editor's recent re-authentication when the role has holders, and for a
  team-bound role it is also owner-only. Giving a user a custom role that
  carries such a permission needs the same step-up.
- The privileged permissions (`permission.PrivilegedPermissions`) are member
  invitation and writes, service accounts, team, role and API key writes,
  secret store access, settings writes, and the two that decide where an
  organization's integrations send data and stored tokens:
  `integrations:manage` and `integrations:scm:write`. Both are held by the
  owner and administrator roles; the built-in member role keeps
  `integrations:scm:write` for its own connections, and a custom role that
  carries either follows the rules above.
- A stored integration secret never follows a changed destination. A
  notification channel update that moves an email channel to another SMTP
  host or port (or weakens its TLS mode) or a Splunk channel to another
  `hec_url` host is refused with 400 unless it carries new credentials, which
  replace the stored ones. A console identity provider update that changes the
  issuer (or the Entra directory) is refused unless the client secret is
  entered again, and a tenant storage configuration that changes the provider,
  endpoint, bucket or region needs new keys. Webhook, Slack and Teams
  channels hold the destination itself as the secret, and Telegram only ever
  sends its token to the Telegram API, so neither can redirect a stored secret.

### One authority for the team role

A person's team role is the highest system role they hold in `user_roles`, read
through the `v_user_effective_role` view (when they hold none, the membership
label capped at member). The label in `tenant_members.role` is what the
membership routes write; a trigger copies it into `user_roles`.

- **System roles change only through the membership.** `owner`, `admin`,
  `member` and `viewer` change with `PATCH /api/v1/tenants/{tenant}/members/{id}`
  (administrator needs the owner plus a recent authentication) and, for
  ownership, with the ownership transfer. The Roles API
  (`POST` / `PUT /api/v1/users/{id}/roles`, `DELETE /api/v1/users/{id}/roles/{roleId}`,
  `POST /api/v1/roles/{roleId}/members/bulk`) and team role bindings accept
  custom roles only and answer 400 for a system role, the owner included. A
  `PUT` replaces the user's custom roles and leaves their team role alone; an
  empty list clears the custom roles. An invitation or an account created by an
  administrator still carries `admin`, `member` or `viewer`, never `owner`.
- **A service account may take two of them.** It has no team role: its
  membership label gives nothing, and the membership route answers 400 for it
  whichever role is asked for (an AI's account too, and a directory group
  sync). `POST` and `DELETE /api/v1/users/{id}/roles`
  therefore accept `viewer` and `fixer` (`role.IsServiceAccountRoleID`, an
  allow-list) for a service account of the caller's own organization, read from
  the database in the transaction that writes the role. The giver holds every
  right of the role, as for a custom role. Every other system role, a person, an
  AI agent's account and an unknown id get the same 400; `PUT` and bulk
  assignment refuse system roles for everybody.
- **A role held through a team counts the same.** Who may approve or verify, which
  approval rule matches a requester and who gets the threat digest are read from
  `v_user_role_grants` (direct and through an active team), for active members
  with an active account.
- **The database backs it up.** A trigger on `user_roles` refuses a new or moved
  owner role row unless the person's membership label is `owner`. The label
  change is the way in and out, so a co-owner cannot be planted.
- **Authorization queries read the view.** Counting owners, approvers or
  notification recipients uses `v_user_effective_role`, never the raw label.
  `tools/lint/rawrole` fails on a new SQL literal that reads `tenant_members.role`
  outside its allowlist (the membership writers, the post-transfer invariant
  check and the owner-role repair controller).

**Owner role without the owner membership (existing data).** Organizations that
planted a co-owner through the old Roles API keep that row; the migration only
checks new writes. List them and decide per organization (remove it with the
membership route as described below, or transfer ownership):

```sql
SELECT ur.tenant_id, ur.user_id, tm.role AS membership_role
FROM user_roles ur
JOIN tenant_members tm ON tm.user_id = ur.user_id AND tm.tenant_id = ur.tenant_id
WHERE ur.role_id = '00000000-0000-0000-0000-000000000001'
  AND tm.role <> 'owner';
```

**Remediation.** The organization's real owner (owner membership label) removes
the row with the membership role route (`PATCH /api/v1/tenants/{tenant}/members/{id}`
with the role the person should have). For a target whose owner role row has no
owner membership, the service accepts the change only when the caller holds the
owner label, is active, is not the target and passed a fresh step-up
re-authentication; anyone else, a system path and a self change are refused. In
one transaction the owner role row is deleted and the chosen role applied (label
and role row together). The change is audited as `owner_role_drift_removed`
(Critical). A member whose label is owner is not drift and still changes only by
an ownership transfer.

Until such a row is resolved, the ownership transfer of that organization is
refused by its post-transfer check (it expects exactly one owner by membership
and by role).

## Middleware Stack

The authorization is implemented through a middleware chain:

```
Request
   │
   ▼
┌─────────────────────────────────────────┐
│ UnifiedAuth                              │ ← Validates JWT (local or OIDC)
│ - Extracts user ID, email, tenant ID     │
│ - Extracts permissions array             │
│ - Extracts role from claims              │
└─────────────────────────────────────────┘
   │
   ▼
┌─────────────────────────────────────────┐
│ UserSync                                 │ ← Syncs user to local DB
└─────────────────────────────────────────┘
   │
   ▼
┌─────────────────────────────────────────┐
│ RequireTenant (for JWT-tenant routes)    │ ← Validates tenant ID in token
│   OR                                     │
│ TenantContext (for URL-tenant routes)    │ ← Extracts tenant from path
└─────────────────────────────────────────┘
   │
   ▼
┌─────────────────────────────────────────┐
│ RequireMembership (URL routes only)      │ ← Verifies team membership
└─────────────────────────────────────────┘
   │
   ▼
┌─────────────────────────────────────────┐
│ Require(permission) / RequireTeamAdmin   │ ← Permission or role check
└─────────────────────────────────────────┘
   │
   ▼
Handler
```

On a URL-tenant route a caller who is not in the organization (never a
member, or offboarded) gets **404 "Tenant not found"**, the exact answer of
an unknown slug or id, so a signed-in account cannot learn which
organizations exist. A suspended member is still in the organization and gets
403. The token-tenant chain (`RequireActiveMembershipFromJWT`) keeps 403: its
organization comes from the caller's own token.

### Organization suspension

Every credential that reaches an organization asks one access gate
(`tenant.AccessGate`, `internal/app/suspension.Gate`) once it knows the
organization; a suspended organization answers **403
`ORGANIZATION_SUSPENDED`** (the message names an owner to ask, and support for
owners; the administrator's reason is never shown). The gate reads
`tenants.status` through a shared Redis cache that the console overwrites on
every change, and fails closed (an unreadable status refuses the request).

| Credential | Where the gate runs |
|---|---|
| Session token (cookie or Bearer), JWT-tenant routes and the WebSocket upgrade | `RequireActiveOrganization` right after authentication in `buildBaseMiddlewares` |
| Session token on `/api/v1/tenants/{tenant}/...` | `RequireActiveOrganizationParam` after `RequireMembership` |
| Token mint and refresh | `AuthService.ExchangeToken` / `RefreshToken`, before the refresh token is spent, plus a backstop in every mint path |
| `oct_` API key | the middleware above, and the key's membership check (`apikey.NewMembershipChecker`) |
| MCP OAuth token | the same membership check, on every MCP request |
| Sensor key (bearer, multi-key store, signed requests, mTLS) | `SensorService` after the sensor's own status check |
| SCIM token | `scim.TokenService.Authenticate` (403 to the IdP) |
| CI run token and the CI token exchange | `cirun.Service.Authenticate` / `Exchange` (after the workload token verified) |
| Inbound Jira and GitHub webhooks | the webhook handlers, after the signature verified |

Open WebSocket connections of the organization close at once. Scheduled work
skips it (see `organization-suspension.md`). The GitHub App installation
webhook is platform-level (installation lifecycle only) and is not gated.

### Step-up re-authentication

Some routes also need **re-verification** in the caller's own session: a
sign-in or a step-up (`POST /api/v1/auth/step-up`, TOTP when the account has
it, else the password) recent enough for the organization's re-verification
policy. The gate runs after the permission check and answers
`403 STEP_UP_REQUIRED` (outside the window) or `403 STEP_UP_UNAVAILABLE` (no
user session, e.g. an API key or an MCP token, refused whatever the policy).
The state is `sessions.step_up_at`, server-side and per session. Two tiers
(owner decision 2026-12-12):

**Critical core** (`requireStepUp()`): always asked, once per 10 minutes or
every time, never off.

- `DELETE /api/v1/tenants/{tenant}`
- `POST /api/v1/organization/ownership-transfer`, `POST .../ownership-transfer/approve`, `POST /api/v1/me/ownership-invitations/{id}/accept`
- `PATCH /api/v1/tenants/{tenant}/settings/security` (MFA, SSO enforcement, IP allowlist, allowed domains, the re-verification policy)
- `POST /api/v1/tenants/{tenant}/settings/sso/changes/{id}/approve`
- `PUT /api/v1/organization/settings/domains/{domain_id}/signup-policy`
- `PUT /api/v1/scim-tokens/group-mappings`
- `DELETE /api/v1/organization/members/{id}/mfa`, `POST .../offboard`, `POST .../erase`
- `DELETE /api/v1/me/account`
- `POST /api/v1/credentials/{id}/reveal`, `POST /api/v1/findings/{id}/evidence-items/{item_id}/reveal`, `POST /api/v1/findings/{id}/hidden-text/reveal`, `POST /api/v1/pentest/campaigns/{id}/secrets/{secret_id}/reveal`
- `POST /api/v1/api-keys`, `POST /api/v1/service-accounts/{id}/api-keys`, `POST /api/v1/scim-tokens`, `POST /api/v1/scim-tokens/{id}/rotate`
- `POST`/`PATCH`/`DELETE /api/v1/organization/trusts…`, `POST .../trusts/{trust_id}/approve`, `POST /api/v1/organization/support-access/grants`

**Sensitive** (`requireStepUpSensitive()` and the closing gates): asked only
when the organization turns the sensitive tier on (off for a new organization
and without a saved policy). Every other route behind step-up, for example
invitations, created users, member, team and role changes, integrations and
their secrets, sensors and enrollment tokens, the secret store and tool
source keys, content sources, storage config, CI settings and trust configs,
SCM connections, MCP consent and clients, scope and exclusion approvals,
scan, retest and exploration approvals, emergency run, audit export,
deleting an API key or a service account, leaving an organization, and the
governance settings. Where a row below says "step-up" for one of these, it
means re-verification when the organization requires it.

Some changes need it only in one case, decided by the service through the
same check (`shared.RecentAuthGate`): making someone an administrator or an
owner or giving a privileged role (every role-assignment, member, invitation
and user-creation path) and renaming the organization's slug ask the
critical tier, even while the sensitive tier is off.

Sensor pairing approval checks the same proof inside its request body. Details,
errors and the threat model: [step-up-reauth.md](step-up-reauth.md). The lists
are test-enforced (`stepUpCoreRoutes` and `stepUpMovedToSensitive` in
`tests/unit/step_up_core_routes_test.go`, the behaviour in
`routes/step_up_routes_test.go`).

## API Routes by Authorization Type

### Public Routes (No Auth)

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Health check |
| `GET /ready` | Readiness check |
| `POST /api/v1/auth/register` | User registration (403 `SIGNUP_NOT_AVAILABLE` unless the sign-up policy is `self_service` or a matching invitation token) |
| `POST /api/v1/auth/login` | User login |
| `POST /api/v1/auth/token` | Token exchange |
| `POST /api/v1/auth/refresh` | Token refresh |
| `POST /api/v1/ci/oidc/exchange` | CI job's OIDC token for a 15-minute run token (RFC-051); the signed token is the credential, every refusal is the same 401, per-IP rate limit |
| `POST /api/v1/ci/runs/{id}/results` · `/baseline-diff` · `/evaluate` | CI run token (`octci_…`) only: one run on one repository asset; another run's id is 404 |

### JWT-Tenant Routes (Tenant from Token)

These routes use the tenant ID embedded in the JWT access token.

They also accept a tenant `oct_` API key (`Authorization: Bearer oct_…` or
`X-API-Key`), **read-only** (GET/HEAD): the tenant comes from the key, the
permissions are the key's scopes narrowed to what its user holds now, the key
is never admin, and credential/account areas (`/api-keys`, `/scim-tokens`,
`/me`, `/notifications`, `/ws`, `/platform`, `/users`, …) refuse keys. Every
ungated route must refuse keys (`tests/unit/apikey_route_policy_test.go`).
Details: [api-keys.md](./api-keys.md).

#### Assets (`/api/v1/assets`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/assets` | `assets:read`; the open-findings numbers of each asset (list, detail, quick view), the `has_findings` and `finding_count` filters and the sort on the count follow the findings list's pentest member rule: a member counts a pentest finding only when on its campaign (for its client role, only one published to them), so neither the number, a filter nor the order reveals one; an administrator counts every finding |
| `GET /api/v1/assets/{id}` | `assets:read` |
| `POST /api/v1/assets` | `assets:write`. A name (or correlated address) that already exists in the organization is a 409 and changes nothing; `details.existing_asset_id` is set only when that asset is in the caller's data scope, otherwise the conflict is generic. Another organization's assets never match. Ingest keeps its own merge path. |
| `PUT /api/v1/assets/{id}` | `assets:write`. Lowering exposure or criticality is decided under the organization's approval policy when it would drop an open P0/P1 finding on the asset (202, the lowered fields wait; [asset risk governance](asset-risk-governance.md)) |
| `PATCH /api/v1/assets/{id}/crown-jewel` · `PUT /{id}/attribute-sources/{attribute}/lock` | `assets:write`; unmarking a crown jewel and locking a lower exposure or criticality follow the same decision |
| `POST /api/v1/assets/{id}/risk-impact` · `GET /{id}/risk-requests/pending` | `assets:write` (preview) · `assets:read` (the pending request); the asset must be in the caller's data scope (404 otherwise) |
| `POST /api/v1/assets/{id}/risk-requests/{request_id}/approve` · `/reject` | `findings:approve`, the asset in the caller's data scope; the requester and the asset's owners never approve (403); step-up when the tier asks for it |
| `POST /api/v1/assets/{id}/risk-requests/{request_id}/cancel` | `assets:write`, the requester only |
| `DELETE /api/v1/assets/{id}` | `assets:delete` + data scope. Refused with 409 (`asset_has_findings`) while the asset has any finding (archive it instead); otherwise a soft delete, audited `asset.deleted` (see [asset-deletion.md](asset-deletion.md)) |
| `POST /api/v1/assets/bulk/reactivate` | `assets:delete`. Undoes a delete until the purge, audited `asset.restored` |

#### Business units (`/api/v1/business-units`)

| Endpoint | Gate |
|----------|------|
| `GET /api/v1/business-units` · `/{id}` | `assets:read` |
| `POST /api/v1/business-units` · `PUT /{id}` · `POST/DELETE /{id}/assets[/{assetId}]` | `assets:write` |
| `DELETE /api/v1/business-units/{id}` | **owner/admin only** (`RequireAdmin`, plus `assets:write`) |

> Deleting a business unit drops its asset links and detaches its child units
> for the whole organization, so it is owner/admin only (owner decision
> 2026-10-02); members keep creating, editing and linking assets.
>
> The gate is not the whole rule: which units a member sees follows their data
> scope (see "Visibility of groups, units and services" under Data scope).

#### AI applications (MCP) (`/api/v1/mcp-access`, `/api/v1/oauth/requests`)

API keys are refused on both prefixes; the tenant is the session's. Design: `mcp-authorization.md`.

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/oauth/requests/{id}`, `POST /{id}/approve`, `/{id}/deny` | any member, on a consent request they claimed (404 otherwise); the grant never exceeds what they hold |
| `POST /api/v1/oauth/requests/{id}/access-request` | any active member, on a consent request they claimed and only when the application is blocked because its publisher is not approved; at most 5 new requests per member per day, 50 waiting per organization (429); audited |
| `POST /api/v1/oauth/requests/{id}/allow-publisher` | owner or administrator (`RequireAdmin`) **and** `settings:write` + a recent sign-in; adds the publisher host of that consent request to the caller's organization policy; audited |
| `GET /api/v1/organization/security-overview` | owner or admin with `settings:read`; the organization comes from the credential; counts and statuses only, no personal data ([security-overview.md](security-overview.md)) |
| `GET /api/v1/audit-logs/export` | `audit:read` and the list's full-data rule; filters as the list; at most 50,000 rows, one export at a time per person, heavy-read cap; audited `audit_log.exported` |
| `GET /api/v1/mcp-access/my-reach` | any member; how many assets a connection of theirs would read and whether their own role may allow all organization data; no other person and no organization total |
| `GET /api/v1/mcp-access/status` | any member; which ways to connect work (at all, API keys, a typed code, DPoP required), on or off, nothing else of the policy; also the public address, whether it is plainly internal, whether signing in works there, and the SHA-256 of the installation's own certificate authorities, all public already |
| `GET /api/v1/mcp-access/skills` | any member; the skills for AI applications built into the server, the same for every organization |
| `GET`/`PUT /api/v1/mcp-access/settings` | `ai:settings:read` / owner or administrator **and** `settings:write` + a recent sign-in; audited |
| `DELETE /api/v1/mcp-access/settings/finding-details` | `ai:settings:limit`: takes the details back; audited |
| `GET /api/v1/mcp-access/requests` | owner or administrator (the organization's waiting requests; requester name, no e-mail or IP) |
| `POST /api/v1/mcp-access/requests/{id}/approve` | owner or administrator **and** `settings:write` + a recent sign-in (loosens the policy); another organization's request is 404; audited |
| `POST /api/v1/mcp-access/requests/{id}/deny` | owner or administrator **and** `settings:write` (tightens nothing, no step-up); 404 across organizations; audited |
| `GET`/`POST`/`DELETE /api/v1/mcp-access/clients` | `ai:settings:read` / owner or administrator **and** `settings:write` + a recent sign-in |
| `GET`/`DELETE /api/v1/mcp-access/connections`, `POST …/{id}/scoped`, `POST …/{id}/without-details` | `ai:connections:manage`: see, end, narrow; allows nothing new; another organization's is 404; `last_used_ip` of others only for an owner or administrator |
| `GET`/`DELETE /api/v1/mcp-access/my-connections`, `POST`/`DELETE …/{id}/ask-first` | any member, own connections only |
| `POST /api/v1/mcp-access/my-connections/{id}/person-reach` | any member, own connections only, with step-up; no API key or application token |
| `GET /api/v1/mcp-access/my-agents` | any member in a browser session, the applications they connected themselves |
| `PUT /api/v1/mcp-access/my-agents/{client_ref}/kinds` | the same, with a recent sign-in when the organization asks for one; somebody else's agent is 404; audited |
| `POST /api/v1/agent-work` | `findings:read`, `ai:work:assign` and `ai:work:assign_own`, in a browser session, to an own agent; a finding out of the caller's data scope is `NOT_FOUND`; needs the AI triage module; audited |
| `POST /api/v1/mcp-access/work-items/{id}/cancel` | `findings:read`, and the giver or an administrator (404 otherwise); audited |
| `GET /api/v1/findings/{id}/agent-work` | `findings:read` on a finding the caller may open; a pentest campaign's client gets none; the note only for its giver |

**Changes made through an application.** A permission says what a connection may
hold; `aiact.DecideAct` then says whether an act runs, asks the person or is not
possible ([ai-acts.md](../specs/ai-acts.md)). It never adds a right. Each
connection has a change mode, `page` today for every one of them: no route,
page or tool sets another. Under any mode a fixed list stays on our page or is
never possible: members, roles, sign-in, settings, integrations, automations,
sensors, service accounts, keys, secrets, approvals, export, deletes that cannot
be brought back and changes of what is scanned.

#### Components (`/api/v1/components`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/components`, `/summary` | `components:read` (counts and facets only over in-scope assets) |
| `GET /api/v1/components/{id}`, `/{id}/versions`, `/{id}/assets`, `/{id}/vulnerabilities` | `components:read` (404 unless an in-scope asset uses the package) |
| `GET /api/v1/components/sbom` | `components:read` (one in-scope asset, or every in-scope asset) |
| `POST /api/v1/components/import` | `components:write` (target asset in scope; rate limited) |
| `GET /api/v1/assets/{id}/components`, `/dependency-paths`, `/dependency-graph` | `components:read` (asset in scope) |
| `GET /api/v1/vex-statements`, `/{id}` | `components:read` (asset-bound statements: asset in scope; statements for every asset: an in-scope asset uses the package; else 404) |
| `GET`/`PUT /api/v1/organization/settings/license-policy` | `settings:read` / owner or administrator **and** `settings:write` (configuration of the caller's organization; a PUT re-evaluates its package links and license findings; audited) |
| `POST /api/v1/vex-statements`, `PATCH`/`DELETE /{id}`, `POST /import` | `findings:approve`, plus `findings:verify` to write a `fixed` statement (create or patch to `fixed`, widen a fixed one, or import a document with any `fixed` statement; the whole import is refused with 403 before anything is written), because `fixed` resolves findings with verification `vex_statement`; `not_affected` and delete need only approve (closes findings: asset-bound needs the asset in scope, 404 otherwise; a statement for every asset needs full data access, 403 otherwise; import rate limited) |

The inventory has no manual create, update or delete (RFC-070): sensors, CI
and SBOM import write it.

#### Findings (`/api/v1/findings`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/findings` | `findings:read` |
| `GET /api/v1/findings/{id}` | `findings:read` |
| `POST /api/v1/findings` | `findings:write` |
| `DELETE /api/v1/findings/{id}` | `findings:delete` (hard delete; the activity timeline goes with the row. An audit event `finding.deleted` is written first with the actor, title, severity, status, source, CVE, asset, fingerprint, tool and the number of activities removed; if that write fails the finding is not deleted) |
| `PATCH /api/v1/findings/{id}/status` | `findings:status`, or `findings:fix_apply` to start and claim one's own fix; moving a finding **out of** an approved false positive or an accepted risk needs `findings:approve` as well (403 otherwise), on this route and on bulk status. A workflow, automation action or ticket webhook cannot move a finding out of a decided status at all (false positive, accepted risk, duplicate; a workflow also not out of resolved) |
| `GET /api/v1/findings/{id}/duplicate-candidates` (suggestions for "mark duplicate", RFC-121) | `findings:triage`. The finding must be in the caller's tenant and data scope (else 404, also for another tenant's id); candidates are filtered with the findings-list scope rules (asset scope rows, private program assets, pentest member visibility), so neither the list nor `known_since` reveals a finding the caller cannot read. Nothing is merged |
| `POST /api/v1/findings/{id}/duplicates` (mark the body's finding a duplicate of `{id}`, RFC-043) | `findings:triage`; refused with 409 (whatever the caller holds) when one finding is a false positive or risk acceptance and the other is not, or the two differ, because a merge writes no approval. Both findings must be in the caller's tenant and data scope (else 404) and on the same asset |
| `GET /api/v1/findings/{id}/issue-links`, `DELETE /api/v1/findings/{id}/issue-links/{other}` (same-issue group, RFC-043 §17) | read: `findings:read`, the finding in the caller's data scope (else 404); members on assets outside the scope are neither listed nor counted. Unlink: `findings:triage`, both findings in the caller's tenant and data scope (else 404); never changes either finding's status |
| `POST /api/v1/findings` with `bounty_report`, `PUT /api/v1/findings/{id}/bounty-report` (bug-bounty report fields, RFC-121) | `findings:write`; setting or changing `reward` or `disclosure` also needs `findings:triage` (403 `TRIAGE_PERMISSION_REQUIRED`, nothing written). Only `bug_bounty` findings; the finding (or the asset on create) must be in the caller's tenant and data scope (else 404); a second finding for the same intake and ref is 409. Audited with old and new values |
| `POST /api/v1/findings/{id}/assign` · `/unassign` · `/actions/assign-to-owners` | `findings:assign` |
| `POST /api/v1/findings/bulk/status` | `findings:bulk_update` **and** `findings:status` (the bulk permission widens the reach of a move; it does not replace the right to make it) |
| `POST /api/v1/findings/bulk/assign` | `findings:bulk_update` **and** `findings:assign` |
| `POST /api/v1/findings/{id}/approvals` (false-positive or accepted-risk request) | `findings:write` or `findings:request`, the finding in the caller's data scope; decided at once (`single_person`) only when the organization's false-positive or risk acceptance level allows it **and** the caller holds `findings:approve` and does not own the asset; bulk, group, import and automation paths never decide alone |
| `GET /api/v1/findings/{id}/decision-reviews/` (open review flags) | `findings:read`, the finding in the caller's data scope (404 otherwise) |
| `GET /api/v1/findings/{id}/closure-proposal/` (the close waiting on one finding) | `findings:read`, the finding in the caller's data scope (404 otherwise); deciding it takes `findings:verify` |
| `GET /api/v1/findings/{id}/kept-open/` (who keeps the finding open) | `findings:read`, the finding in the caller's data scope (404 otherwise) |
| `DELETE /api/v1/findings/{id}/kept-open/` (take the choice back) | `findings:verify`, the finding in the caller's data scope (404 otherwise) |
| `POST /api/v1/findings/{id}/decision-reviews/keep` (keep a decision under review) | `findings:approve`, the finding in the caller's data scope (404 otherwise); never a delegated credential or an AI agent; not the asker of a decision a second person approved |
| `POST /api/v1/approvals/bulk/approve` and `/bulk/reject` (at most 100 requests and groups, and at most 1,000 findings counting those inside groups) | `findings:approve`; approve also step-up for the call. Each id goes through its single path (policy, four-eyes, step-up per tier, data scope per item); another organization's or an out-of-scope id is reported `skipped`/`not_found`; reject needs a reason |
| `POST /api/v1/approvals/batches/{id}/self-approve` (sole member's own group exception) | `findings:approve`; the requester, the organization's only active person and an owner, no member removed in 7 days, a fresh authenticator code and a reason, every member in the caller's data scope; audited `finding_approval.batch_self_approved` (high) |
| `POST /api/v1/approvals/batches/{id}/items/{finding_id}/reject` (leave one member out) | `findings:approve`, every member in the caller's data scope, never the group's requester; audited `finding_approval.batch_member_rejected` |
| `GET /api/v1/organization/settings/finding-approvals` | `findings:read` |
| `PATCH /api/v1/organization/settings/finding-approvals` | owner or administrator **and** `settings:write` **and** step-up; a lower `fp_approval` or `accept_approval` level takes effect after 24 hours, raising at once; lowering a level or `second_look_percent`, relaxing the policy and changing `backup_contact_email` are **owner only** (403 for an administrator); audited `finding_approval.settings_changed` (high; critical with metadata `loosened` when a lowering is scheduled), approvers told (owners and administrators included; title "Finding approvals lowered") |
| `GET /api/v1/organization/settings/ai/auto-triage`, `…/queue` | `ai:settings:read` or `ai:settings:limit` |
| `GET /api/v1/organization/settings/ai/use-cases`, `…/autonomy`, `…/assistant` | `settings:read`, `ai:settings:read` or `ai:settings:limit` |
| `PUT /api/v1/organization/settings/ai/auto-triage`, `…/use-cases/{use_case}`, `…/autonomy`, `…/assistant`, `…/queue` | `ai:settings:limit`. Whoever is no owner or administrator only tightens: anything else is `403 AI_LOOSENING_ADMIN`, nothing is stored, and the refusal is audited once a minute with a count. One function decides (`ailimit.OnlyTightens`); what it does not know is a loosening. A loosening by an owner or administrator needs a recent sign-in as before, is audited and the owners and administrators are told; pausing never asks for one. A setting changed since it was read is 409 |
| `DELETE /api/v1/organization/settings/ai/masking/real-data`, `…/real-data/secrets`, `…/evidence` | `ai:settings:limit`: takes back what was allowed |
| `GET /api/v1/organization/settings/ai`, `…/masking` | `ai:settings:read`; never the key of the provider |
| `PUT /api/v1/organization/settings/ai`, `POST …/test`, `PUT …/masking`, `POST …/masking/*` | owner or administrator **and** `settings:write` + a recent sign-in (the preview without) |
| `PUT /api/v1/organization/settings/scan-governance/mode`, `PUT …/rules` | mode: owner; rules: owner or administrator; both step-up and a reason. Lowering the mode or loosening an enforcing rule is audited critical and every owner and administrator is told |
| `POST /api/v1/findings/{id}/verify` | `findings:verify` |

> The finding **action** routes (status, triage, assign, bulk, verify) are gated on
> **precise granular permissions**, not the coarse `findings:write` (AUTHZ-05).
> `verify` is a separate permission from `status`/`triage` to keep
> **separation of duties** — the person who triages a finding should not be able to
> self-verify their own fix (AUTHZ B1, api#505). Migration `000217` backfilled the
> four granular perms onto every role that already held `findings:write`, so the
> tightening is honest-not-breaking: nobody lost an action they could perform before.

#### Finding lifecycles (`/api/v1/lifecycle-sub-statuses`, `/api/v1/lifecycles`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/lifecycle-sub-statuses`, `GET /api/v1/lifecycles` · `/{id}` · `/{id}/versions` · `/{id}/versions/{version_id}` | `findings:read` |
| `POST /api/v1/lifecycle-sub-statuses` · `PATCH /{id}` · `DELETE /{id}` (archive) · `POST /{id}/reactivate` | `findings:lifecycles:write` |
| `POST /api/v1/lifecycles` · `PATCH /{id}` · `DELETE /{id}` (archive) · `POST /{id}/versions` · `PUT /{id}/versions/{version_id}` · `POST /{id}/versions/{version_id}/test` | `findings:lifecycles:write` |
| `POST /api/v1/lifecycles/{id}/versions/{version_id}/publish` | `findings:lifecycles:write` + re-verification when the organization requires it (sensitive) |
| `GET /api/v1/findings/{id}/retest-check` | `findings:read` (finding data scope) |
| `PUT` · `DELETE /api/v1/findings/{id}/retest-check`, `POST /api/v1/findings/{id}/retest-check/test` | `findings:retest_checks:write` (finding data scope; [retest checks](finding-retest-checks.md)) |
| `POST /api/v1/findings/{id}/retest-check/approve` | `scope:approve` + re-verification when the organization requires it (sensitive); never the author of the version |

> Organization configuration (no finding data), tenant from the token; another
> organization's sub-status, lifecycle or version is 404. A lifecycle can only
> add constraints to the status moves the platform allows
> ([RFC-110](../rfcs/RFC-110-tenant-lifecycles.md)); `findings:lifecycles:write`
> is granted to owners and administrators by default (migration
> `finding_lifecycles_permission`).

#### Exploration leads (`/api/v1/exploration/leads`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/exploration/leads` · `/{id}` | `assets:read` |
| `POST /api/v1/exploration/leads` | `scans:execute` |
| `POST /api/v1/exploration/leads/approve` | `scans:approve` + re-verification when the organization requires it (sensitive) |
| `POST /api/v1/exploration/leads/reject` | `scans:approve` |
| `GET /api/v1/exploration/summary` · `POST /api/v1/exploration/summary/refresh` | `assets:read` (organization-wide figures only with full data access or organization dashboards; otherwise scoped) |

#### Exposures (`/api/v1/exposures`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/exposures` · `/{id}` · `/stats` · `/{id}/history` | `findings:read` |
| `POST /api/v1/exposures` · `/ingest` · `/{id}/resolve` · `/{id}/reactivate` · `/{id}/start-progress` | `findings:write` |
| `PATCH /api/v1/exposures/{id}/severity` | `findings:severity` |
| `POST /api/v1/exposures/{id}/accept` · `/{id}/false-positive` · `/{id}/disposition/reject` | `findings:approve` |
| `DELETE /api/v1/exposures/{id}` | `findings:delete` |

> Accepted and false-positive are the dispositions a finding reaches only
> through the approval workflow (`FindingStatus.RequiresApproval`: request with
> `findings:write`, approve with `findings:approve`, never your own request).
> Exposures have no request/approve records, so these two transitions are
> gated on the approver permission itself: a `findings:write` holder (member)
> gets 403 and must ask an approver. The reason is kept in the exposure's state
> history. For a **high or critical** exposure the two transitions take two
> people: the first approver's call stores a pending request
> (`exposure_disposition_requests`, answer 202), a different approver's call
> for the same disposition applies it, and `/{id}/disposition/reject` drops it
> (the requester's own reject cancels). The requester never confirms their own
> request; the owner may, only when nobody else holds the route's permissions
> (audited Critical). Low and medium exposures keep the one-step path. The
> rule reads the **highest** severity the exposure ever had
> (`exposure_events.peak_severity`, only raised), so re-ingesting the same
> exposure with a lower severity does not turn it into a one-step decision. See
> [finding-status-lifecycle.md](finding-status-lifecycle.md#four-eyes-on-exposure-dispositions).

#### Attack paths (`/api/v1/attack-surface`, `/api/v1/threat-models`)

The computed attack routes have their own read permission, so a role can hold
the inventory (`assets:read`: assets, their relationships and the
neighbourhood) without the ranked route to compromise it. Owner, admin and
member hold it; viewer does not; custom roles that held `assets:read` were given
it by migration `20261126022931_attack_paths_read_permission`. API keys and MCP
grants must name it.

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/attack-surface/stats` | `assets:read` |
| `GET /api/v1/attack-surface/attack-paths` · `/attack-paths/{id}` · `/exposure-chains`, MCP `get_exposure_chains` | `attack_surface:paths:read` |
| `GET /api/v1/threat-models` · `/{id}` · `/{id}/coverage` | `attack_surface:paths:read` |
| `POST /api/v1/threat-models/generate` | `assets:write` and `attack_surface:paths:read`; shares the per-organization heavy-read cap (4 at once, the rest wait) |
| Dashboard widget `attack_paths.to_crown_jewels` (personal and organization dashboards) | `attack_surface:paths:read`; without it the widget reads `unsupported` / `forbidden` with no rows |

Derived yes/no signals stay under their own permissions: `on_attack_path` on
an exposure (`exposures:read`) and the attack-path reason in a finding's
priority explanation (`findings:read`). They say that an asset sits on some
route, never which route, so they are not the attack recipe this permission
guards.

#### Scope targets a limited member adds

In every approval mode, a target added or put into effect by a member whose
data scope is limited waits for approval by somebody with access to all
assets, unless it is one exact name or address that matches an asset they see
and none they do not (RFC-054, "Data scope"). `approval.needs_full_access`
says so.

A program entry takes effect on the attestation of the program's terms. One
that overlaps the organization's own scope (a target, an exclusion or a
verified domain) waits the same way when the person's data scope is limited
(RFC-065, "Own scope").

`PUT /api/v1/scope/settings` needs access to all assets besides
`attack_surface:scope:approve`: the settings hold for the whole organization.

#### Scope exclusions (`/api/v1/scope/exclusions`)

An exclusion stops scans from touching whatever it matches. Whether it is a
two-person control follows the organization's scan approval mode (RFC-073
§6, owner decision 2026-10-10: approvals are for scans, not scope entries):


A permanent `not_ours` or `retired` exclusion closes findings, so in every mode
one added by a member whose data scope is limited waits for approval by somebody
with access to all assets, unless they see every asset it matches.

What an exclusion matches here includes the assets it leaves out by another
name: one that had the name before, that an asset with the name was merged
into, or that records it as its host name. For an exact name it also includes
the assets on the dedicated addresses recorded for the name. A member who does
not see such an asset cannot change or lift the exclusion. While an exclusion
they requested waits for approval they can remove it, and nothing else.

- **Off (default) and On:** `attack_surface:scope:write` is enough. A new
  exclusion is in effect at once and records its creator as `approved_by`
  (nobody else reviewed it; the audit entry carries the state after). Extending
  it keeps it in effect; deactivating, deleting or shortening it needs only the
  route's permission and step-up (deactivate, delete), not a second person.
- **Strict:** the rules below. An unreadable mode counts as Strict.

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/scope/exclusions` · `/{id}` | `attack_surface:scope:read` |
| `POST /api/v1/scope/exclusions` · `PUT /{id}` · `POST /{id}/activate` · `/{id}/deactivate` | `attack_surface:scope:write` |
| `POST /api/v1/scope/exclusions/{id}/approve` · `/{id}/reject` | `attack_surface:scope:exclusions:approve` (owner, admin) |
| `DELETE /api/v1/scope/exclusions/{id}` · `POST /bulk/delete` | `attack_surface:scope:delete` |
| Strict: taking an exclusion **in effect** out of effect: `/{id}/deactivate`, `DELETE`, bulk delete, or a `PUT` that moves `expires_at` earlier (a past date included) | in addition `attack_surface:scope:exclusions:approve`, and the caller must not be the requester (403 otherwise; research doc 15, L-07) |

In Strict:

- A new exclusion is created `pending` and is applied nowhere — not to scan
  target selection, not to `POST /scope/check`, not to coverage — until it is
  approved. Only an approved, `active`, unexpired exclusion is in effect
  (`in_effect: true` in the response); every consumer reads exclusions through
  `ExclusionRepository.ListActive`, which filters on exactly that.
- `scope:write` (held by members) only requests an exclusion.
  `attack_surface:scope:exclusions:approve` is granted to the owner and admin
  system roles (migration 000267); custom roles get it only when a tenant adds
  it.
- The requester (`created_by`) cannot approve their own exclusion, even when
  they hold the approve permission: 403, the same separation of duties as
  finding approvals.
- `reject` moves a pending exclusion to `rejected`; it can then be deleted but
  never approved or activated (409).
- `activate` only works on an approved exclusion (409 otherwise), so it cannot
  be used to skip the approval.
- Extending the window of an approved exclusion (a later `expires_at`, or
  removing it) sends it back to `pending`; shortening it keeps the approval.
- Removing protection is the same two-person control as granting it
  (`Exclusion.AuthorizeReduction`): deactivating, deleting or shortening an
  exclusion in effect needs the approve permission and someone other than the
  requester. Before, `scope:write` (a member default) could switch off the
  exclusion protecting a production host and then scan it. Changes to an
  exclusion not in effect (pending, inactive, rejected, expired) and edits of
  the reason keep their ordinary permission. The web console disables the
  switch for callers without the approve permission.
- Known gap: rows from before `created_by` was recorded have no requester, so
  the not-the-requester check cannot apply to them.
- After an organization leaves Strict, its `pending` exclusions take effect
  within the hour when their requester sees all they match. One that would
  close critical, P0 or known exploited findings stays pending (it applies
  nowhere) until a person confirms it.
- Every change to a scope target or exclusion (create, update, delete, bulk
  delete, activate, deactivate, approve, reject) is one audit entry
  (`scope_target.*`, `scope_exclusion.*`) with the caller and the state before
  and after (RFC-040 §5.11). Changes that widen what is scanned (a new or
  re-activated target, a deleted or deactivated exclusion) are `high`
  severity. Tools and tenant tool configs (`tool.*`, secret-looking config
  values masked) and scanner templates (`scanner_template.*`, content hash
  only, never the content) are audited the same way. Refused changes write
  nothing.
- Exclusions that were `active` before migration 000267 were marked approved
  (`approved_by = 'system:pre-approval-grandfathered'` where none was recorded)
  so they stay in effect; inactive and expired ones need an approval to come
  back.

Where an exclusion in effect applies (RFC-042 F16). A failed exclusion
lookup stops the path; nothing is scanned or discovered without it (fail
closed):

| Path | Effect of a match |
|------|-------------------|
| Scan trigger (direct targets and asset-group members) | Target dropped from the run; a run whose every target is excluded is refused (`ALL_TARGETS_EXCLUDED`) |
| `POST /api/v1/scan-workflows/runs` | Target dropped from `context.targets`, the rest run; every target excluded is refused. The same run is refused (400 `TARGET_REFUSED`) for a target the scan target validator or zone routing refuses (private address outside every zone, loopback, link-local/metadata, uncovered). `scan_zone_id` in the caller's context is ignored and set from the routing |
| Tenable rolling coverage dispatcher | Asset skipped this rotation (its cursor still moves, so it does not hold the top of every batch); same for a target the validator or zone routing refuses. A batch stays in one zone and the command is stamped with it |
| Certificate Transparency discovery | An excluded watched domain is not queried; an excluded host gets no exposure |
| Ingest | A NEW asset matching by name, repository URL or address (and a root domain or resolved IP derived from one) is not added: counted as `assets_skipped_excluded`, named in the warnings, its findings skipped and never attached to another asset. An asset already in the inventory is not changed or deleted |

All of them go through the same matcher (`scope.Service.ExcludedTargets` /
`LoadExclusionMatcher`); the pipeline and coverage paths go through
`scan.Service.ResolveDispatchTargets`, which applies a scan's checks (scan
create's target validator, exclusions, zone routing) in one call.

#### Scan zones (`/api/v1/scan-zones`, RFC-023)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/scan-zones` · `/{id}` · `/coverage` | `sensors:zones:read` |
| `POST /api/v1/scan-zones` | `sensors:zones:write` |
| `PATCH /api/v1/scan-zones/{id}` | `sensors:zones:write` |
| `PUT` · `DELETE /api/v1/scan-zones/{id}/sensors/{sensorId}` | `sensors:zones:write` |
| `DELETE /api/v1/scan-zones/{id}` | `sensors:zones:delete` |

> Seeded by migration `000231`: owner and admin hold all three, member and
> viewer hold `sensors:zones:read` (RFC-023 D16). Object level: every query
> carries `tenant_id`, and `scan_zone_sensors` has composite foreign keys
> `(tenant_id, zone_id)` and `(tenant_id, sensor_id)`, so a zone or sensor of
> another tenant cannot be linked even by a wrong handler. See
> [scan-zones.md](scan-zones.md).

#### Organization wordlists (`/api/v1/wordlists`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/wordlists` · `/{id}` · `/preview` | `scans:content:read` |
| `POST /api/v1/wordlists` · `PATCH /{id}` · `DELETE /{id}` | `scans:content:write` |

> An organization's own DNS label lists, joined inline into its subdomain
> enumeration jobs ([wordlists.md](wordlists.md)). Tenant from the token;
> every query carries `tenant_id`, so another organization's list is 404.
> The preview returns counts and list names only, never a label. Every
> change is audited (`wordlist.created|updated|deleted`, metadata only).

| Route | Permission |
|---|---|
| `GET /api/v1/content-rules` · `/{id}` | `scans:content:read` |
| `POST /api/v1/content-rules` · `/test` · `PATCH /{id}` · `DELETE /{id}` | `scans:content:write` |

> An organization's own detection rules ([rule-packs.md](rule-packs.md)). Tenant from the token; every
> query carries `tenant_id`, so another organization's rule is 404 and never joins another engine. The
> test runs a draft on a pasted sample and returns masked matches only. Every change is audited
> (`content_rule.created|updated|deleted`, metadata only).

#### Proxy pools (`/api/v1/proxy-pools`, RFC-034)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/proxy-pools` · `/{id}` · `/assignments` | `sensors:egress:read` |
| `POST /api/v1/proxy-pools` | `sensors:egress:write` |
| `PATCH /api/v1/proxy-pools/{id}` | `sensors:egress:write` |
| `PUT /api/v1/proxy-pools/{id}/endpoints` · `PATCH /{id}/endpoints/{endpoint_id}` | `sensors:egress:write` |
| `PUT /api/v1/proxy-pools/assignments/{sensor_id}` | `sensors:egress:write` |
| `DELETE /api/v1/proxy-pools/{id}` | `sensors:egress:delete` |

> Every route above except the reads also asks for step-up (critical tier, never off).
>
> Seeded by migration `sensor_proxy_pools`: owner and admin only (a pool
> decides where every scan's traffic exits and holds credentials);
> `sensors:egress:write` and `:delete` are admin-only, so no custom role may
> carry them (trigger extended in the same migration). Object level: every
> query carries `tenant_id`; endpoints and assignments have composite foreign
> keys `(tenant_id, pool_id)` and `(tenant_id, sensor_id)`, so a pool or
> sensor of another tenant, or a shared sensor, cannot be linked. No response
> carries a credential. The sensor side
> (`POST /api/v2/sensor/commands/{id}/egress-report`) answers only the sensor
> holding the command's lease under the epoch in its body; the pool's
> credentials are a task secret (`POST /api/v2/sensor/commands/{id}/secrets`:
> trusted, key-bound lease holder only, sealed; [task-secrets.md](task-secrets.md)). See
> [sensor-proxies.md](sensor-proxies.md).

#### Content catalog (`/api/v1/content`, RFC-099)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /packages` · `/packages/{namespace}/{name}` · `/installs` · `/requests` · `/settings` · `/trust` | `content:read` |
| `POST /installs` · `POST /installs/{ns}/{name}/update` · `/rollback` · `DELETE /installs/{ns}/{name}` · `POST /requests/{id}/approve` · `/reject` | `content:install` + a recent sign-in; nobody approves their own request |
| `PUT /installs/{ns}/{name}/pin` · `POST /requests/{id}/cancel` (requester only) | `content:install` |
| `PUT /settings` (approval option) | `settings:write` + a recent sign-in |
| `POST /private-packages` · `POST /private-packages/{ns}/{name}/{version}/revoke` | `content:publish` + a recent sign-in |

Another organization's installation or request answers 404. Owners and administrators hold all three content
permissions; members and viewers hold `content:read` (migrations `002571`, `002886`). `/api/v1/admin/content-catalog`: any
platform administrator reads the trust status; `POST /import` needs a super admin, a reason and a fresh console
authenticator code, and is audited.

#### Scan windows (`/api/v1/scan-window-policies`, `/api/v1/scan-windows`, `/api/v1/scan-window-overrides`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/scan-window-policies` · `/{id}`, `POST /api/v1/scan-window-policies/preview` | `scans:read` |
| `POST /api/v1/scan-window-policies` · `PATCH /{id}` · `DELETE /{id}` | `scans:windows:manage` |
| `POST /api/v1/scan-windows/preview` | `scans:read` (an asset id out of the caller's data scope is 404) |
| `GET /api/v1/scan-window-overrides` | `scans:read` |
| `POST /api/v1/scan-window-overrides` · `DELETE /{id}` | `scans:windows:override`; creating also needs a current code from the caller's authenticator app in the body |

> `scans:windows:manage` (migration `001760`) and `scans:windows:override`
> (migration `001761`, renamed from `scans:freeze:override`) are granted to
> owner and admin and may be put on custom roles. Object level: every query
> carries `tenant_id`; a selector id must be the organization's own (422
> otherwise, the same answer whether it exists elsewhere or not); an
> override's policy is the same tenant's by the composite foreign key. The
> claim enforces the windows for every command path; bug-bounty program
> windows are never overridden. See [scan-windows.md](scan-windows.md).

#### Sensors (`/api/v1/sensors`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/sensors` · `/stats` · `/{id}` · `/{id}/config-templates` · `/available-capabilities` · `/content-policy` | `sensors:read`; host name and addresses (`hostname`, `ip_address`, `key_last_used_ip`) are returned to owners and administrators only |
| `GET /api/v1/sensors/{id}/config-report` (setup checklist, research/26) · `GET /quarantined-results` · `/quarantined-results/{qid}` (the preview carries asset values and finding titles from the raw report) | `sensors:write` (owner/admin) |
| `GET /api/v1/sensors/{id}/readiness` (what still stops the sensor from scanning, research/466) | `sensors:read`, own organization's sensors only (a shared sensor and another organization's are 404). Each fix says whether the caller holds the permission it needs; the add-to-scope fix lists the zones' private ranges only with `sensors:zones:read` (otherwise the count); the host-confinement item is `unknown` without `sensors:write` |
| `POST /api/v1/sensors` · `PUT /{id}` · `POST /{id}/regenerate-key` · `/activate` · `/deactivate` · `/revoke` | `sensors:write`; creating a sensor and regenerating its key also need re-verification when the organization requires it (sensitive) (they mint a persistent key) |
| `PUT /api/v1/sensors/content-policy` · `POST /content/refresh` · `POST /{id}/content/refresh` (scanner content, RFC-031) | `sensors:write` |
| `DELETE /api/v1/sensors/{id}` | `sensors:delete` |

> **Sensors and their keys are owner/admin only** (owner decision
> 2026-10-02). Every write above creates, rotates or invalidates a sensor
> credential (`rda_…`), so `sensors:write` and `sensors:delete` are held by
> owner and admin only; migration `000246` removed `sensors:write` from the
> member role (viewer never had it). Members and viewers keep `sensors:read`.
> Scan-zone sensor assignment (`sensors:zones:write`) hands out no key and was
> already owner/admin only (`000231`).
>
> **No custom role may carry them** (settings decision B1, 2026-10-04):
> `sensors:write`, `sensors:delete`,
> `sensors:zones:write`, `sensors:zones:delete`, `sensors:egress:write` and
> `sensors:egress:delete` are admin-only
> (`pkg/domain/permission/admin_only.go`). The role service refuses them on
> create and update, whoever edits the role (400), and a trigger on
> `role_permissions` refuses a row that would put one on a custom role
> (migration `000945`, which also stripped them from existing custom roles and
> kept the report in `role_permissions_admin_only_stripped`). Custom roles
> keep the read permissions and `sensors:commands:write`.
>
#### Sensor pairing and grants (RFC-052)

| Endpoint | Permission Required |
|----------|---------------------|
| `POST /api/v2/sensor/pairing` · `POST /pairing/{id}/reveal` · `GET /pairing/{id}` · `POST /pairing/{id}/confirm` | none by bearer key: every request is RFC 9421-signed by the key being paired; per-address and global caps; no tenant until claimed (RFC-052 §4.4) |
| `POST /api/v1/sensor-pairings/lookup` · `POST /expectations` · `GET /expectations/{id}` · `POST /{id}/deny` | `sensors:pair` |
| `POST /api/v1/sensor-pairings/{id}/approve` | `sensors:approve` + step-up re-authentication + the fingerprint the host shows, picked out of three (a wrong pick closes the request); stating `ranges` also needs `sensors:zones:write`, and `trusted: true` also needs `sensors:grant:widen` (a new sensor of the organization's own console expectation only; both are checked before anything is written, and the zone, the sensor and its trusted grant commit in one transaction) |
| `GET /api/v1/sensors/{id}/grant` · `GET /api/v1/sensors/grant-profiles` · `GET /api/v1/sensors/grant-summaries` · `GET /api/v1/sensors/identity-policy` | `sensors:read` |
| `PUT /api/v1/sensors/{id}/grant` | `sensors:grant:narrow` when every dimension narrows or stays (demoting the trust level included); `sensors:grant:widen` otherwise, promoting to trusted included (checked in the service against the stored grant) |
| `PUT /api/v1/sensors/identity-policy` | require key-bound identity: `sensors:grant:narrow`; allow bearer keys again: `sensors:grant:widen` + re-verification when the organization requires it (sensitive) |
| `POST /api/v1/sensors/{id}/revoke` · `POST /{id}/keys/{keyId}/revoke` | `sensors:write` or `sensors:revoke` |

> `sensors:pair`, `sensors:approve`, `sensors:grant:narrow`,
> `sensors:grant:widen` and `sensors:revoke` are held by owner and admin and
> are admin-only (no custom role may carry them). Object level: a pairing has
> no tenant until an approver binds it to theirs; re-pairing a sensor of
> another tenant, and reading or changing another tenant's grant, answer 404.

> **Revoking a sensor goes through `POST /{id}/revoke` only**: `PUT /{id}`
> with `status: revoked` returns 400, so every revocation carries a reason and
> the Critical `sensor.revoked` audit event.

#### Audit log (`/api/v1/audit-logs`)

| Endpoint | Gate |
|----------|------|
| `GET /api/v1/audit-logs` · `/stats` · `/{id}` · `/resource/{type}/{id}` | `audit:read` (owner/admin only) **and** full data access: a caller whose data scope is restricted gets 403 (`details.required = "full data access"`), because audit rows carry the names, messages and change diffs of assets and findings outside their scope |
| `GET /api/v1/audit-logs/user/{id}` | `audit:read` and full data access, **or `{id}` is the caller** (`RequirePermissionOrSelf`; user sessions only, not API keys) — everyone reads their own activity on `/account/activity` |
| `GET /api/v1/audit-logs/verify` | owner/admin (`RequireAdmin`) |
| (no tenant rebaseline) | the audit-chain rebaseline is admin-console only: `POST /api/v1/admin/tenants/{tenantId}/audit-chain/rebaseline` |

> The organization audit log (actor emails, IPs, every action) is owner/admin
> only: migration `000246` removed `audit:read` from member and viewer.
> Rebaseline overwrites the tamper-evident chain, so it is owner-only: an
> administrator must not be able to re-sign the chain over their own changes.

#### API keys (`/api/v1/api-keys`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/api-keys` · `/{id}` | `integrations:api_keys:read` — owner/admin see every key of the organization; anyone else sees **only their own keys** (another user's key reads as 404) |
| `GET /api/v1/api-keys/reach` | `integrations:api_keys:write`: how many assets a new key of the caller would read (their own count, never another person's) |
| `POST /api/v1/api-keys` · `/{id}/revoke` | `integrations:api_keys:write` (owner/admin); create also needs **step-up** |
| `DELETE /api/v1/api-keys/{id}` | `integrations:api_keys:delete` (owner/admin) + **re-verification when the organization requires it** (sensitive) |
| `GET /api/v1/organization/settings/api-keys` | `integrations:api_keys:read` or `:write`, or `settings:read` (the organization's maximum key lifetime; organization from the token) |
| `PUT /api/v1/organization/settings/api-keys` | owner or administrator **and** `settings:write`; a longer maximum needs a recent sign-in (service-level), is audited high and every owner and administrator is told; a shorter one applies at once |

> Keys belong to the user who minted them (`api_keys.user_id`). The list shows
> key names, scopes and last-used IPs, so a member or viewer is filtered to
> their own keys in the handler (`ownKeysOnly`).
>
> A key must have a user. A key with no user (a legacy organization key) has
> no data scope to carry, so authentication refuses it and the data-scope
> enforcer resolves it to a scope with no rows (a request with an API key and
> no user is never treated as an internal call). Migration `002895` revokes the
> remaining ones.

#### SCIM tokens (`/api/v1/scim-tokens`)

| Endpoint | Gate |
|----------|------|
| `GET /api/v1/scim-tokens` · `GET/PUT /group-mappings` | owner/admin (`RequireAdmin`); a `PUT` that adds, changes or removes a mapping **to admin** is owner only (service check, 403) |
| `POST /api/v1/scim-tokens` · `POST /{id}/rotate` · `DELETE /{id}` | **owner only** (`RequireOwner`); create and rotate also need **step-up** |

> A SCIM token can create, suspend and re-role every member, so minting and
> revoking one is the owner's decision (owner decision 2026-10-02). Which IdP
> group makes someone an administrator is the owner's decision too: only an
> owner-configured mapping grants or removes admin through SCIM (23b S-H1; see
> `scim-provisioning.md`).

#### Billing

`settings:billing:read` is owner/admin only (migration `000246` removed it from
member and viewer). There is no billing API route today; the permission gates
the billing page in the UI.

#### Finding evidence (`/api/v1/findings/{id}/evidence-items`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/findings/{id}/evidence-items` | `findings:read` + data scope (404 outside it) |
| `PATCH /api/v1/findings/{id}/evidence-items/{item_id}`, `PUT /api/v1/findings/{id}/evidence-items/order` | `findings:write` + data scope (404 outside it) + the item must belong to that finding; a pentest finding also passes the campaign's evidence-write rule; audited |
| `POST /api/v1/findings/{id}/evidence-items/{item_id}/reveal` | `findings:evidence:reveal` + data scope + per-user rate limit + **step-up** (API keys cannot); audited |
| `POST /api/v1/findings/{id}/hidden-text/reveal` | the same, for a value in the written text of a pentest, bug bounty or red team finding; a pentest finding also needs access to its campaign |
| `GET/PUT /api/v1/organization/settings/evidence` | owner/admin; PUT audited |

> **Evidence secrets are reveal-only.** Reads return the tool's proof with
> every secret value (auth headers, cookies, tokens, detected credentials)
> masked as `«secret:kind#n»`; the values are AES-256-GCM encrypted apart
> (`finding_evidence_secrets`, bound to tenant, item and placeholder) and kept
> for the tenant's secret retention (default 30 days).
> `findings:evidence:reveal` is held by owner and admin by default (migration
> `001223`) and can be given to custom roles. Every reveal writes
> `finding.evidence_revealed` (item, placeholder names, purpose; never values)
> before answering, and a finding timeline entry; it answers 503 if the audit
> event cannot be written. See [finding-evidence.md](finding-evidence.md).

#### Leaked credentials (`/api/v1/credentials`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/credentials` · `/{id}` · `/{id}/related` · `/identities` · `/identities/{identity}/exposures` · `/stats` | `findings:credentials:read` |
| `POST /api/v1/credentials/import` · `/import/csv` · `/{id}/resolve` · `/reactivate` | `findings:credentials:write` |
| `POST /api/v1/credentials/{id}/accept` · `/{id}/false-positive` · `/{id}/disposition/reject` | `findings:credentials:write` **and** `findings:approve` (same dispositions and the same four-eyes rule as the exposure routes) |
| `POST /api/v1/credentials/{id}/reveal` | `findings:credentials:reveal` + **step-up**; audited; 20 per person in 10 minutes |

> **The leaked secret is reveal-only.** Read endpoints (here and under
> `/api/v1/exposures`) return `secret_masked` and `secret_fingerprint` (a
> keyed HMAC), never the plaintext. `findings:credentials:reveal` is held by
> owner and admin by default (migration `000232`) and can be given to custom
> roles. Member and Viewer hold none of the three. The exposure register leaves
> leaked accounts out without `findings:credentials:read` and does not change
> them without `findings:credentials:write`. Every reveal writes `credential.revealed` to the audit log
> before the secret is returned, and the call answers 503 if the audit event
> cannot be written. At rest the secret is AES-256-GCM encrypted with
> `APP_ENCRYPTION_KEY` (`details.secret_value_enc`); the server seals legacy
> plaintext rows on start, and `cmd/encrypt-credentials` does the same offline.

#### CI runs, trust and the gate (`/api/v1/ci`, RFC-051)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/ci/runs` · `/runs/{id}` | `scans:ci:read` or `scans:ci:runs:read` (fewer fields, below) |
| `GET /api/v1/ci/pipelines` · `/pipelines/{id}` · `/trust-configs` · `/trust-configs/{id}` · `/gate-policies` · `/gate-overrides` | `scans:ci:read` |
| `POST /api/v1/ci/trust-configs` · `PUT /{id}` · `DELETE /{id}` · `PUT /api/v1/ci/settings` · `/api/v1/ci/scm-apps/*` writes · `POST /api/v1/ci/pipelines/{id}/retire` · `GET /api/v1/ci/pipelines/{id}/retire-preview` | `scans:ci:write` |
| `POST /api/v1/ci/gate-policies` · `PATCH /{id}` · `DELETE /{id}` · `PUT`/`DELETE /api/v1/ci/coverage/expectations/{id}` | `scans:ci:policy` |
| `POST /api/v1/ci/gate-overrides` · `POST /{id}/revoke` | `scans:ci:override` |

> `scans:ci:write` (trust configurations, CI settings and code host
> connections issue or admit upload credentials) is admin-only, like the sensor
> key permissions: owner and admin carry it, no custom role may (the
> `role_permissions` trigger, last replaced by `002120`). `scans:ci:policy`
> (gate policies, coverage expectations; loosening needs step-up) and
> `scans:ci:override` (break-glass, step-up, every administrator alerted) can
> be delegated: the AppSec engineer role template carries both. Members and viewers have
> `scans:ci:read`. Runs and overrides follow the data scope of the repository
> asset (list: SQL condition; by id, and break-glass on a repository: 404 out of
> scope). Every change, every token exchange (issued or refused after
> verification) and every verdict is audited; no token is ever written.
> Pipelines follow the repository data scope like runs.
>
> `scans:ci:runs:read` is for the person who fixes: the runs of the
> repositories in their data scope, and the runs on a finding, nothing else of
> CI. Its answer leaves out the trust configuration, pipeline, environment,
> gate policy, the person who started the run, the reason and author of a
> break-glass and what was posted at the code host; findings in the reasons
> need `findings:read` (`handler/ci_run_narrow.go`). No built-in role carries
> it (they have `scans:ci:read`); the Security analyst, Security lead and Remediation owner
> templates do. Whoever holds `scans:ci:read` may give it (`permission.Covers`).

#### Rule sources and the secret store (`/api/v1/content-sources`, `/api/v1/secret-store`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/content-sources` · `/{id}` · `/{id}/snapshots` · `/{id}/snapshots/{snapshot_id}` | `scans:sources:read` |
| `POST /api/v1/content-sources` · `PUT /{id}` · `PUT /{id}/credential` · `POST /{id}/webhook` · `POST /test` · `POST /{id}/test` | `scans:sources:write` + **re-verification when the organization requires it** (sensitive) |
| `DELETE /{id}/credential` · `DELETE /{id}/webhook` · `POST /{id}/sync` | `scans:sources:write` |
| `DELETE /api/v1/content-sources/{id}` | `scans:sources:delete` + **re-verification when the organization requires it** (sensitive) |
| `POST /{id}/snapshots/{snapshot_id}/approve` (promote) · `POST /{id}/rollback` | `scans:sources:approve` + **re-verification when the organization requires it** (sensitive) |
| `POST /{id}/snapshots/{snapshot_id}/reject` | `scans:sources:approve` |
| `POST /hooks/content-sources/{id}` | public: the source's own webhook secret (constant-time compare); only queues a sync |
| Secret store `GET` / `POST`,`PUT`,`POST /{id}/rotate` / `DELETE` | `scans:secret_store:read` / `:write` and owner/admin / `:delete`; every write also needs **re-verification when the organization requires it** (sensitive) |
| Tool source keys `GET /api/v1/tool-sources` / `PUT /{source}/key`,`PATCH /{source}` / `DELETE /{source}/key` ([task-secrets.md](task-secrets.md)) | `scans:secret_store:read` / `:write` and owner/admin / `:delete` and owner/admin; every write also needs **re-verification when the organization requires it** (sensitive). A key is never returned |

> **Rule sources** ([content-sources.md](content-sources.md)). Owners and
> administrators hold every `scans:sources:*` permission (migration
> `content_sources` adds `scans:sources:approve` to both); the built-in Member
> and Viewer roles read only. Every route takes the tenant from the token:
> another organization's source, and a hidden platform source, answer 404 for
> every operation; an offered platform source is readable as a projection (no
> URL, credential, CA, schedule, webhook or error text) and every change to it
> answers 403. The fetch credential is write-only: encrypted with the
> installation key and bound to the source id, the organization and the host;
> changing the host clears it. Under the review policy, and for every candidate
> that raises the tier, the member who last changed what the source fetches
> cannot promote the candidate (four-eyes, 403 `FOUR_EYES`, audited as denied).
> Template sources and their `credential_id` binding to the secret store are
> removed.

#### Organization-wide scan configuration

Owner and administrator only, on top of the permission: `PUT /api/v1/scan-profiles/{id}/quality-gate`, `POST /api/v1/scan-profiles/{id}/set-default`, `PATCH /api/v1/tools/settings`, `PATCH /api/v1/tools/{id}/settings` (each changes what every scan of the organization runs with), and `DELETE /api/v1/secret-store/{id}`. A member whose role carries the write permission is refused with 403; the web console hides these controls from members. The general profile routes hold the same rule: `PUT /api/v1/scan-profiles/{id}` refuses a member who changes the pass/fail rule or edits the default profile, and `POST /api/v1/scan-profiles` refuses a member who creates the profile as the default (403). A member still creates profiles and edits their other fields, and may send the pass/fail rule back unchanged. `PUT /api/v1/easm/settings` is owner or administrator **and** `settings:write`.

> Writing the credential store is owner/admin only, so a member cannot replace a credential an administrator's configuration authenticates with. The built-in Member role no longer holds `scans:secret_store:write` (migration `002905`).

> **Secret store writes.** `PUT /secret-store/{id}` changes metadata only and
> leaves absent fields unchanged (`description: ""` clears it, `expires_at: null`
> clears the expiry; `expires_at` is RFC 3339 and must be in the future). The
> secret is replaced only by `POST /secret-store/{id}/rotate` (same credential
> type; `key_version` and `last_rotated_at` advance). Update, rotate (High),
> delete (High) and decrypt (High) are audited with the acting user. All lookups are by tenant and id.

> Custom templates are validated before use. For Nuclei, the `code`,
> `javascript` and `headless` protocols are refused on the **parsed** document
> (`execProtocolKey`), so JSON, flow-style YAML, escaped or differently-cased
> keys cannot hide them. Rule source snapshots are linted the same way
> ([content packs](content-packs.md)).

#### Scans and commands: secret-looking config values

| Endpoint | Permission Required | `scanner_config` secrets |
|----------|---------------------|--------------------------|
| `GET /api/v1/scans` · `/{id}` | `scans:read` | masked (`********`) unless the caller has `scans:write` |
| `GET /api/v1/scans/{id}/export` | `scans:read` | always masked (`********`): the file leaves the platform |
| `GET /api/v1/commands` · `/{id}` | `commands:read` | `payload` masked the same way unless the caller has `scans:write` |
| `PUT /api/v1/scans/{id}` | `scans:write` | a `********` where the stored value would be masked keeps the stored value |

Target names in scans, runs, run logs, task logs and commands follow the reader's data scope:
[target names in scans and runs](scan-run-names.md).

> Masked values are exactly those listed in `scanner_config_warnings`
> (`pkg/domain/scan/config_secrets.go`, `config_redact.go`). Owners and
> admins pass `scans:write` through the usual bypass. Sensor command claims
> are not user responses and carry the real values.

#### Vulnerabilities (`/api/v1/vulnerabilities`) - Global

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/vulnerabilities` | `vulnerabilities:read` |
| `GET /api/v1/vulnerabilities/{id}` | `vulnerabilities:read` |
| `GET /api/v1/vulnerabilities/cve/{cve_id}` | `vulnerabilities:read` |
| `POST /api/v1/vulnerabilities` | `vulnerabilities:write` |
| `PUT /api/v1/vulnerabilities/{id}` | `vulnerabilities:write` |
| `DELETE /api/v1/vulnerabilities/{id}` | `vulnerabilities:delete` |

#### Vulnerabilities list actions (`/api/v1/vulnerability-exposures`)

Each acts on the open findings of the selected CVEs that the list's filter
selects for the caller (tenant, data scope, private programs compiled as the
caller); the CVE ids and the filter only narrow that set. Audited.
([vulnerability page](vulnerability-page.md#bulk-actions))

| Endpoint | Permission Required |
|----------|---------------------|
| `POST /api/v1/vulnerability-exposures/exception/preview`, `POST /api/v1/vulnerability-exposures/exception` | `vulnerabilities:read` + `findings:read` + `findings:write`; at most 500 findings; decided by the organization's approval policy (one or two approvers) |
| `POST /api/v1/vulnerability-exposures/retests` | `vulnerabilities:read` + `findings:read` + `findings:verify`; at most 50 findings per request, the per-finding cooldown and in-flight caps apply |
| `GET /api/v1/vulnerability-exposures/export` | `vulnerabilities:read` + `findings:read` + `findings:export`; one export per user at a time, the findings export allowlist |
| `GET/POST /api/v1/views`, `GET/PUT/DELETE /api/v1/views/{id}` | Route: the read permission of at least one list that has views. Then the read permission of the list the view's page key names, from the page registry ([saved views](saved-views.md)): `vulnerabilities:read` for `page=vulnerabilities`, `scans:read` for `page=scans`, and so on. An unknown key is 400; without the permission a key is 403 and a view by id is 404. `share_with_org` needs `findings:views:share` (owner and administrator by default) |

#### Dashboard (`/api/v1/dashboard`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/dashboard/stats` | `dashboard:read` |

#### Dashboard data (`/api/v1/dashboard-data`)

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/dashboard-data/` | owner or administrator (`RequireAdmin`) |
| `POST /api/v1/dashboard-data/rebuild` | owner or administrator (`RequireAdmin`); once per organization per hour, shared with the console route (`docs/architecture/dashboards.md`) |

#### Sidebar pins (`/api/v1/me/pins`)

A member's pins in one organization ([sidebar pins](sidebar-pins.md)). Self-scoped: the tenant and user come from
the session and every statement filters on both.

| Endpoint | Permission Required |
|----------|---------------------|
| `GET /api/v1/me/pins` | self; a quick or saved view pin is returned only with `findings:read`, a saved view only while the caller can see it; counts are compiled as the caller (data scope, private programs, pentest membership) |
| `PUT /api/v1/me/pins` | self; at most 12; a page pin must be an in-app path; quick and saved view pins need `findings:read`, and a saved view must be visible to the caller (404 otherwise) |

#### Dashboards (`/api/v1/me/dashboards`, `/api/v1/organization/dashboards`)

Two kinds ([dashboards](dashboards.md)). Personal dashboards are the caller's
own: the layout routes of `/me/*` are self-scoped (no permission gate) and every
query filters on the caller's tenant and user, so another user's or tenant's
dashboard is 404. The routes that compute figures need `dashboard:read`, and
each metric needs the permission of what it counts.
Organization dashboards belong to the organization.

| Endpoint | Permission Required |
|----------|---------------------|
| `GET/POST /api/v1/me/dashboards`, `GET/PUT/DELETE /api/v1/me/dashboards/{id}`, `POST …/{id}/default`, `PUT …/{id}/schedule` | self (owner only) |
| `POST /api/v1/me/dashboards/{id}/share` | self; recipients must be active members of the tenant; each gets a layout copy of their own (audited) |
| `GET /api/v1/me/dashboards/widget-catalog` | self (static catalog, no data) |
| `GET /api/v1/me/dashboards/{id}/data`, `POST …/{id}/refresh`, `POST /api/v1/me/dashboards/widget-preview` | `dashboard:read`; self (owner only); a widget whose metric counts findings needs `findings:read`, one that counts assets needs `assets:read` (otherwise it is returned as unsupported with reason `forbidden` and no figure); figures follow the caller's own data scope and pentest campaign membership; Refresh now budgeted (1/min per person and dashboard, 30/h per organization) |
| `GET /api/v1/organization/dashboards`, `GET …/{id}`, `GET …/{id}/data`, `POST …/{id}/refresh` | `dashboards:org:view` (or `dashboards:org:manage`); a viewer outside the dashboard's audience gets it left out of the list and 404 by id; managers see every one with its audience. Data and refresh name only what the viewer can open |
| `POST /api/v1/me/dashboards` with `from_organization_dashboard_id` ("duplicate to mine") | `dashboards:org:view` + audience; copies the layout into a new personal dashboard of the caller |
| `POST /api/v1/organization/dashboards`, `PUT/DELETE …/{id}`, `POST …/{id}/default`, `PUT …/order`, `PUT …/{id}/audience`, `PUT …/{id}/schedule` | `dashboards:org:manage` (owner and admin by default), audited |
| `GET /api/v1/organization/settings/dashboards` | `dashboard:read` |
| `PUT /api/v1/organization/settings/dashboards` | owner or admin, audited |

`dashboards:org:view` replaced `dashboard:aggregate` (migration
`dashboard_ownership`) and counts as full-data grade (`permission.IsFullDataGrade`):
a role holding it is privileged, so an outside member holding it needs a
second factor and binding it to a team is owner-only.

Totals on an organization dashboard are the same for every viewer. The names
in its lists are limited to what the viewer can open: their data scope, their
campaigns and the entity permission of the metric
([dashboards](dashboards.md#scope-and-isolation)).

### URL-Tenant Routes (Tenant from URL)

These routes require the tenant ID in the URL path and use database-based membership verification.

#### Teams (`/api/v1/tenants`)

| Endpoint | Required Role |
|----------|---------------|
| `GET /api/v1/tenants` | Any authenticated |
| `POST /api/v1/tenants` | Any authenticated |
| `GET /api/v1/tenants/{tenant}` | Any authenticated |

> These responses carry the tenant's `settings` map, which every member can
> read. Secrets stored in settings (`api.webhook_secret`, `ai.api_key`, and any
> key whose name marks it as a secret) are **write-only**:
> `tenant.RedactSettings` removes them and adds `<key>_configured: true|false`.
> The webhook signing secret is set with the owner-only
> `PATCH /api/v1/tenants/{tenant}/settings/api`.

#### Team Management (`/api/v1/tenants/{tenant}`)

| Endpoint | Required Role |
|----------|---------------|
| `GET /api/v1/tenants/{tenant}/members` | Team viewer+; **emails, last sign-in and second-factor status only for owner/admin** (others get ids, names, avatars, roles; `search` matches names only) |
| `GET /api/v1/tenants/{tenant}/invitations` | Team viewer+ |
| `PATCH /api/v1/tenants/{tenant}` | Team admin+ (a new `slug`: owner only + **step-up**) |
| `PATCH /api/v1/tenants/{tenant}/members/{id}` | Team admin+; **owner only when the target is an administrator**; people only, 400 for a service account |
| `POST /api/v1/tenants/{tenant}/members/{id}/suspend` · `/reactivate` | Team admin+; **owner only when the target is an administrator** |
| `GET /api/v1/tenants/{tenant}/members/{id}/access-report` | Team admin+ (`members:read`): what the member holds and owns. `full_data` says the member sees every asset, by a role of their own or a team's (`visible_assets` counts scope rows and is then not their reach); false while disabled |
| `POST /api/v1/tenants/{tenant}/members/{id}/offboard` | Team admin+ (`members:write`); **owner only when the target is an administrator**; reassignment targets must be active members of the same organization |
| `POST /api/v1/tenants/{tenant}/members/{id}/erase` | **Team owner only**; only after offboarding, and only when no other organization has, had or invited the account (409 `MEMBER_ERASE_NOT_ALLOWED`) |
| `POST /api/v1/organization/ownership-transfer` | **owner only** (`RequireOwner` + service check) + **step-up**; the new owner is an active person of the same organization with two-factor on, not managed by another organization (RFC-095 §3.5) |
| `DELETE /api/v1/organization/ownership-transfer` | **owner only** |
| `GET /api/v1/organization/ownership-transfer` · `POST .../approve` · `POST .../reject` | any member at the route (`team:read`); the service answers 404 unless the caller is the owner who asked (read) or the member asked (read, approve, reject); approve needs **step-up** and re-checks everything in one transaction |
| `POST /api/v1/tenants/{tenant}/members/{id}/reset-2fa` | Team admin+; **owner only when the target is an owner or administrator**; never the caller themself; the caller needs the same authority in **every other organization** the target belongs to (the factor is account-wide). See `user-two-factor-authentication.md` › Recovery |
| `POST /api/v1/tenants/{tenant}/invitations` | Team admin+; `group_ids`: only teams the inviter may add a member to (a team carrying a privileged role: owner + **step-up**), checked again for the inviter at acceptance |
| `DELETE /api/v1/tenants/{tenant}/invitations/{id}` | Team admin+ |
| `GET /api/v1/organization/invitations/{invitation_id}/email` | Team admin+ (`members:invite`); another organization's invitation answers like an unknown one (404) |
| `POST /api/v1/tenants/{tenant}/users` | Team admin+ (creates an account + one-time set-password link; RFC-025) |
| `POST /api/v1/tenants/{tenant}/users/{userId}/setup-link` | Team admin+ (only an unused account that belongs to this organization only). The link takes the account over before its first sign-in, so an **owner or admin target needs an owner**, and the caller must be able to grant every role the target holds (403 otherwise). The platform console never uses this route: it issues a new organization's owner link under the first-owner rule (emailed only, see Organizations). |
| `PATCH /api/v1/tenants/{tenant}/settings/security` | **Team owner only** + **step-up** (refuses an IP allowlist that excludes the caller's IP, and a stricter two-factor rule that would refuse the caller's own session: 409 `TWO_FACTOR_SET_UP_YOURS_FIRST`) |
| `GET /api/v1/organization/settings/security/two-factor-impact` | owner (`RequireOwner`) + `settings:read`; the organization comes from the credential (counts only: connections and API keys a two-factor rule would end, and the people it touches). Who has to act is listed by `GET /api/v1/tenants/{tenant}/members?two_factor=to_do`, **owners and administrators only** (403 otherwise; `docs/specs/stricter-two-factor-rule.md`) |
| `GET /api/v1/organization/limits` | owner or admin (`RequireAdmin`) + `settings:read`; the organization comes from the credential (the limits that apply, usage, unavailable features; no operator notes; `docs/architecture/limits.md`) |
| `GET /api/v1/organization/join-requests` | owner or admin (`RequireAdmin`) + `team:members:read` (the organization's own requests; RFC-104) |
| `POST /api/v1/organization/join-requests/{request_id}/approve`, `.../reject` | owner or admin + `team:members:write`; approve grants viewer, Remediator or member only; another organization's request is 404 |
| `GET /api/v1/organization/settings/domains` | owner or admin (`RequireAdmin`) + `settings:read` (the organization's own domains only) |
| `PUT /api/v1/organization/settings/domains/{domain_id}/signup-policy` | **owner only** (`RequireOwner`) + `settings:write` + **step-up**; a domain of another organization is 404 (RFC-104) |
| `DELETE /api/v1/tenants/{tenant}` | **Team owner only** + **step-up**; schedules the deletion (202, `deletion_due_at`): the organization is refused to every credential at once and deleted after 14 days (`organization-deletion.md`) |
| `POST /api/v1/auth/organization-deletion/cancel` | refresh-token session (body, or cookie + CSRF pair); the service requires an **active owner** of the organization (same 403 otherwise, existing or not) whose session meets the organization's entry rules (`CheckEntryToStopDeletion`: a rule nobody can meet while the organization is closed is replaced by a sign-in within the last 10 minutes); token-exchange rate limit |
| `POST /api/v1/organization/leave` | any member (`team:read`) + **re-verification when the organization requires it** (sensitive), for themselves in the credential's organization; refused for the only owner (RFC-104) |
| `DELETE /api/v1/me/account` | the caller's own account + **step-up**; refused while the caller is the only owner of an organization (RFC-104) |

> **Peer administrators are the owner's** (owner decision 2026-10-02, AUTHZ
> B3). Changing the role of, suspending, reactivating or removing a member who
> is an administrator (or owner) needs the caller to be the owner; anyone else
> gets 403 (`TenantService.authorizeMemberChange`). The same holds on the RBAC
> paths (`/api/v1/users/{id}/roles`, assign/remove/bulk): only an owner may
> change another administrator's role set (`grant_guard.go`). Administrators
> still manage members and viewers, and may change their own membership. SCIM
> (no human actor) is not a peer and keeps its own rules: it grants or removes
> admin only through a mapping the owner configured, and the role changes a
> mapping save causes run as the person who saved it.
>
> **Only the owner makes someone an administrator** (settings decision B2,
> 2026-10-04). Adding a member as `admin`, changing a member's role to
> `admin`, inviting someone or creating a user with the system admin role, and
> granting the system admin role on the RBAC paths (assign, set, bulk) all need
> the caller to be the owner; anyone else gets 403
> (`TenantService.authorizeAdminPromotion`,
> `RoleService.authorizeAdminPromotion`). An administrator who edits their own
> role set may keep the admin role they hold. Step-up re-authentication for
> this action is planned with the step-up primitive (settings plan P1-01).
> A membership role change is one transaction (label and system role
> together).
>
> **Granting roles** (invitations and created users) is anti-escalation checked:
> a caller who is not an organization admin may grant only roles whose
> permissions they hold, and the owner role is never grantable. The membership
> role is derived from the granted RBAC roles (`member` if they include the
> system member/admin role, else `viewer`) and the granted roles become the
> user's exact role set, so the `tenant_members` → `user_roles` trigger cannot
> add more.

#### Invitations (`/api/v1/invitations`)

| Endpoint | Required Role |
|----------|---------------|
| `POST /api/v1/invitations/lookup` | Public (token in the body, rate limited) |
| `POST /api/v1/invitations/decline` | Public (token in the body, rate limited) |
| `POST /api/v1/invitations/accept` | Any authenticated (email must match) |
| `POST /api/v1/invitations/accept-with-refresh` | Refresh token (email must match) |

The `/api/v1/invitations/{token}/...` paths are deprecated aliases of these (RFC-041) with the same chains.

### User Routes (`/api/v1/users`)

| Endpoint | Required Auth |
|----------|---------------|
| `GET /api/v1/users/me` | JWT |
| `PUT /api/v1/users/me` | JWT |
| `PUT /api/v1/users/me/preferences` | JWT |
| `GET /api/v1/users/me/tenants` | JWT |
| `POST /api/v1/users/me/change-password` | JWT (local auth only) |
| `GET /api/v1/users/me/sessions` | JWT (local auth only) |
| `DELETE /api/v1/users/me/sessions` | JWT (local auth only) |
| `DELETE /api/v1/users/me/sessions/{id}` | JWT (local auth only) |

### Build version

| Endpoint | Required Auth |
|----------|---------------|
| `GET /api/v1/version` | JWT (any signed-in user; no `oct_` keys) |
| `GET /api/v1/admin/version` | Console session (any admin role) |

The running build (`version`, `commit`, `build_time`, `channel`) for Help >
About. Deliberately not on the public `/health`: an unauthenticated client
cannot fingerprint the build. Release images stamp it with `-ldflags` from the
tag; the dev container's air build stamps `<highest tag>-dev`; an unstamped
binary reads the checkout's `.git` (`pkg/version`).

### Real-time WebSocket (`/api/v1/ws`)

The socket opens the tenant's real-time stream, so the upgrade is held to the
same tenant gates as any session tenant route ([RFC-045](../rfcs/RFC-045-websocket-auth.md)).

| Endpoint | Required Auth |
|----------|---------------|
| `GET /api/v1/ws` | Session access token from the `auth_token` cookie (browser, same origin) or `Authorization: Bearer`; no `oct_` keys. Tenant chain: revoked-session check, SSO enforcement, organization IP allowlist, `RequireTenant`, active membership, read rate limit (`realtimeMiddlewares`). Origin must be in `CORS_ALLOWED_ORIGINS` (exact match); a cookie-authenticated upgrade without an Origin is refused |

- No credential travels in the URL. The single-use ticket
  (`GET /api/v1/auth/ws-token`) and the short-lived JWT fallback were
  removed; a `?ticket=` parameter is ignored.
- A suspended member, a user who is not a member of the token's tenant, a
  caller outside the organization's IP allowlist (403 `IP_NOT_ALLOWED`), a
  password session in an SSO-enforced tenant and a revoked session are
  refused at the upgrade.
- When the revoked-session lookup itself fails (the store is down), a session
  that was signed out cannot be told from a live one. Every route behind the
  unified authenticator then fails closed for writes (POST, PUT, PATCH,
  DELETE answer 503 with `Retry-After`) at once, and for reads (including the
  WebSocket upgrade) after a 2-minute window that starts at the first failure
  and ends at the first successful lookup, so a short outage does not sign
  everyone out. The permission-version check keeps its own, separate
  behaviour (see Permission caching).
- The browser always opens the socket on the UI's own origin: the gateway
  routes `/api/v1/ws` to the API, and the web server (`server-with-ws.mjs`,
  all-in-one image and Helm) or `next dev` forwards it with the `Cookie` and
  `Origin` headers. Cross-site WebSocket deployments are not supported; serve
  the path on the UI origin.
- After the upgrade, every channel subscription is authorized by
  `websocket.Hub.defaultAuthorize` against the connection's user and tenant
  (own `user:{tenant}:{user}` only, own `tenant:{id}` only, permission +
  data scope for `finding:`/`triage:`, `scans:read` for `scan:`).
- **The socket is bound to its session** ([RFC-045](../rfcs/RFC-045-websocket-auth.md)).
  The server closes it with code `4401`:
  - at the expiry of the access token it was opened with, and at most 15 minutes
    (less up to 60 s of jitter) after it opened, so gates that publish no
    event (IP allowlist edits, SSO enforcement, data scope) are re-applied
    on the reconnect;
  - when its session is signed out or revoked: every path that writes the
    session revocation store (logout, sign out device / everywhere,
    password change, 2FA enrolment, user or member suspension, session-limit
    eviction, OIDC back-channel logout) also publishes on Redis `ws:revoke`,
    and every API instance closes its matching sockets;
  - when the user's membership or role in its tenant changes (permission
    version bumped or dropped: role assigned, removed or redefined, member
    role changed, member removed or suspended).
- Limits: 10 sockets per user per instance (more → `4429`), 50 subscriptions
  per socket, 10 messages/s (burst 60; abuse → `1008`), 4 KiB frames, 60 s
  read deadline with server pings. Nothing is delivered after the server's
  close frame.

### Platform Admin Routes (`/api/v1/admin/*`)

Platform admin routes are for OpenCTEM operators, NOT tenant users. They
authenticate **only** with a **console session** (RFC-022: `/login` password
sign-in + mandatory TOTP, server-side session in the `admin_session` cookie,
scoped to `/api/v1/admin`; cookie-authenticated writes must pass the
`admin_csrf` double-submit check: `admin_csrf` is HttpOnly on `/api/v1/admin`,
and the console echoes the token it received in the sign-in and validate
responses and keeps in memory). There are **no admin API keys**: an
`X-Admin-API-Key` or `Authorization: Bearer` header authenticates nothing here,
so every admin action has passed TOTP. The session resolves to an
`admin_users` row and the platform roles it holds. The tenant JWT never
authenticates these routes, and the admin session never reaches tenant routes.

**Platform roles (RFC-134).** Authorization is by platform permission, a
catalogue of `platform.*` keys in `pkg/domain/platformauthz`, held through
platform roles stored in `platform_roles`, `platform_role_permissions` and
`platform_role_assignments` (console database role only; no foreign key to the
tenant role tables; the tenant catalogue may never use the `platform.` prefix,
enforced by CHECK constraints on both sides). Built-in roles: `platform_owner`
(everything), `platform_admin`, `platform_viewer` (the three base roles, one
per administrator, kept in step with `admin_users.role` = `super_admin`,
`ops_admin`, `readonly` by a trigger), and the additional roles `operator`,
`support`, `security_auditor` and `billing`. The role-to-permission matrix is
in `platformauthz.BuiltinRoles`.

Authorization is enforced at the **route layer**: every console route is listed
with its permission in `adminRoutePermissions`
(`internal/infra/http/routes/admin_permissions.go`), and the console route
registration adds `AdminAuthMiddleware.RequirePlatform(permission)` to it. A
console route that is not listed panics at registration, so nothing is served
unclassified (deny by default). `TestLegacyTiersKeepTheirRoutes` pins the three
base roles to the tiers' previous matrix; `TestPlatformRoleRouteMatrix` checks
every built-in role against every route. Handlers check a permission only for
part of a response or request (member e-mails `platform.tenants.members.read`,
owner recovery `platform.tenants.owner_recovery`).

Three actions on a platform user hand over or replace a person's proof of
identity: the password-reset link (`POST /api/v1/admin/platform-users/{user_id}/reset-link`),
marking an e-mail verified (`.../mark-verified`) and the two-factor reset
(`.../mfa/reset`). They need `platform.users.credentials`, which only the owner
role holds (account support and `platform_admin` hold `platform.users.support`,
not this); each takes a fresh step-up (never the session's step-up
window), a reason and the audit row, and the two-factor reset still needs a
second administrator's approval.

Without email, a new organization owner's set-password link
(`POST /api/v1/admin/platform-users/{user_id}/setup-link`, body
`organization_id`) needs `platform.tenants.owner_bootstrap`, the permission
that creates that owner and already returns its first link: it only replaces
that link, for an owner account that was never used and belongs to that one
organization, while nobody else has used the organization. Fresh step-up, reason, support rate limit, audited.

**Acting permissions.** With `ADMIN_ELEVATION=required` (default) a request
acts with the baseline (read) permissions of the roles held unless the console
session holds a live elevation (`POST /api/v1/admin/auth/elevate {role}`, a
**fresh** step-up, 15-60 minutes, one platform role whose permissions are all
held, or the tier names `ops_admin` / `super_admin`; `DELETE` ends it); it then
also acts with that role's permissions. `GET /admin/auth/validate` returns
`roles`, `permissions` (acting) and `max_permissions`. Additional roles are
given and taken with `platform.roles.assign` (owner only, fresh step-up, reason,
never to oneself, only roles whose permissions the caller holds); the base role
follows `admin_users.role`. Reference: `platform-permissions.md` (generated). Elevation never
rides a step-up window another action opened: it takes a fresh authenticator
code or a security-key confirmation given within the last minute, and that
proof then opens the five-minute step-up window for the protected actions that
follow. The role columns below name the base role that holds a route's
permission (super_admin = platform owner, ops_admin = platform admin, any
admin = every role).

**Step-up on protected actions.** Every identity, privilege and platform-trust
change also takes the route-level step-up (`middleware.RequireAdminStepUp`): a
fresh console authenticator code in the `X-Admin-Step-Up` header, or the
five-minute step-up window of the same console session (one confirmation,
recorded in `admin_sessions.step_up_at`, covers the protected actions that
follow). Without either the API answers `401 ADMIN_STEP_UP_REQUIRED` and the
console asks for a code and retries (a refused code the form sent itself
goes back to that form's code field instead); an administrator with no console
authenticator gets `403 STEP_UP_UNAVAILABLE`. Each confirmation is audited
(`console.step_up`, the purpose names the action), a wrong code counts toward
the sign-in lockout. Every console write is classified in
`adminWriteInventory` (`routes/admin_step_up_inventory_test.go`): step-up,
routine (with the reason), or sign-in; CI fails on an unclassified write.
Some acts never ride that window and ask each time, with a code or a
security-key confirmation given for them: everything that changes who is a
platform administrator, what they hold or how they sign in (create, promote,
change, delete, reset credentials, emergency-access test, identity-provider
unbind, platform role give and take, security-key removal), besides the
settings, account-recovery and organization-ownership actions marked "fresh"
below. Ending another administrator's session, cancelling a pending promotion
and renaming one's own security key stay on the window: they give nobody
access. `TestAdministratorSignInRoutesNeverRideTheWindow` fails on a new
administrator sign-in route that uses the window without being listed there.
Every write is step-up except the routine ones: an organization's limits and
idle exemption, rejecting an access request, the e-mail test, announcements,
threat-intel sync, AI-client blocks and target mappings. Where a row below
says "a fresh authenticator code", that is this step-up (a body `totp_code`
is still accepted and checked the same way).

**Network.** Every `/api/v1/admin` route, the sign-in steps included, answers
only to `ADMIN_ALLOWED_CIDRS` (default private networks; 403
`ADMIN_NETWORK_NOT_ALLOWED` otherwise; `middleware.AdminNetworkGate` around the
whole server).

**Personal data.** A `readonly` administrator sees counts, not people:
`GET /api/v1/admin/tenants/{tenantId}/users` returns `by_role` counts with an
empty `data` and `redacted: true`, organizations carry `owner_count` with an
empty `owner_emails`. Every member-list view is audited
(`organization.users_view`).

| Endpoint | Required Role |
|----------|---------------|
| `GET /api/v1/admin/auth/validate` | any admin |
| `GET /api/v1/admin/platform-users?q=` | **ops_admin+** (3+ characters; account-level facts only; people's emails are not for read-only); accounts linked to a platform administrator are left out of the rows and the tab counts below **super_admin**; 120 reads/min per administrator |
| `GET /api/v1/admin/platform-users/{user_id}` | **ops_admin+** (audited `platform_user.view`); 404 for an administrator-linked account below **super_admin**; same read limit |
| `POST /api/v1/admin/platform-users/{user_id}/revoke-sessions`, `/unlock`, `/password-reset`, `/verification-emails` | **ops_admin+** + **step-up**, `reason` required (10-500), 20/min per administrator, audited `platform_user.<action>`; 409 for a platform administrator's or an erased account; links are emailed, never returned |
| `POST /api/v1/admin/platform-users/{user_id}/block`, `/unblock` | **ops_admin+** + **step-up**, `reason` required (10-500), 20/min per administrator; **critical** admin audit `platform_user.blocked` / `platform_user.unblocked`; 409 for a platform administrator's or an erased account, or when already in that state. A blocked account (`users.status = 'suspended'`) is refused at sign-in and on every request (session token, API key, MCP token); its sessions end at once. See `organization-suspension.md` |
| `GET /api/v1/admin/console-sessions` | **super_admin** (every administrator's open console session) |
| `DELETE /api/v1/admin/console-sessions/{console_session_id}` | **super_admin** + `reason` (10-500) + a fresh authenticator code; audited high `console.session_ended`; the caller's own current session is refused |
| `GET /api/v1/admin/approvals` | **super_admin** (four-eyes requests: open ones and the last 30 days; whether another super admin can approve) |
| `POST /api/v1/admin/approvals` | **super_admin** + **step-up**, `reason` (1-1000); **critical** audit `approval.requested`; 409 when no other super admin can approve |
| `POST /api/v1/admin/approvals/{id}/approve` | **super_admin** + a **fresh** step-up (never the session window); never the requester (403, also a table constraint), never a break-glass account; **critical** audit `approval.approved` |
| `POST /api/v1/admin/approvals/{id}/reject` · `/cancel` | reject: **super_admin** + step-up, not the requester; cancel: the requester only; **critical** audit. A protected action without its approval answers `428 SECOND_APPROVAL_REQUIRED` (RFC-022 revision 24) |
| `GET /api/v1/admin/operations` | any admin (build, schema, database, Redis, queues, sensor versions, controllers; no tenant content) |
| `GET /api/v1/admin/system` | any admin, read-only, no step-up (service health, free space, backup age, certificate expiry, version; aggregates only, no paths or tenant content; RFC-114) |
| `GET /api/v1/admin/keys` | any admin (`platform.settings.read`), read-only, no step-up (the key inventory: purpose, source, public key ids and certificate fingerprints, dates, status; never key material or secret values; [keys-and-trust.md](keys-and-trust.md)) |
| `GET /api/v1/admin/announcements` | any admin |
| `POST /api/v1/admin/announcements`, `POST /api/v1/admin/announcements/{announcement_id}/cancel` | **ops_admin+**, `reason` (10-500), audited `announcement.create` / `announcement.cancel` |
| `GET /api/v1/admin/overview` | any admin (counts and organization names only; no tenant content, no administrator emails) |
| `POST /api/v1/admin/auth/login`, `/mfa` | public (rate-limited, cross-site guard; the account's email and password, then the console TOTP; no tenant session involved) |
| `POST /api/v1/admin/auth/logout` | public (ends the caller's own console and `/login` session) |
| `POST /api/v1/admin/auth/password` | any admin (the only write allowed while `password_change_required`) |
| `GET /api/v1/admin/auth/idp` | public (enabled + display name of the platform IdP, nothing else) |
| `POST /api/v1/admin/auth/idp/start`, `/idp/callback` | public (token-exchange rate limit, 20/min; state bound to the `admin_idp` cookie, single use) |
| `POST /api/v1/admin/administrators` | **super_admin** + **fresh step-up** (audited with the optional reason; `break_glass` audited high). An optional `platform_role` (with a reason of 10 characters or more) also needs `platform.roles.assign`, is given in the same transaction and audited on its own row; when that role cannot be given nobody is created, and one that would wait for a second approval is refused with `409 ROLE_NEEDS_APPROVAL`. Invitation by e-mail, no password returned; a new super admin also needs a second super admin's approval and, while approvals are on, working platform e-mail |
| `POST /api/v1/admin/users/{id}/reset-credentials` | **super_admin** + **fresh step-up** + a second super admin's approval (audited with the optional reason; not self) |
| `POST /api/v1/admin/users/{id}/break-glass-test` | **super_admin** + **fresh step-up** (audited with the optional reason; not the break-glass account itself) |
| `DELETE /api/v1/admin/users/{id}/idp-binding` | **super_admin** + **fresh step-up** (audited high with the optional reason) |
| `GET/PUT/DELETE /api/v1/admin/platform-idp` | **super_admin**; writes + a **fresh** authenticator code (never the step-up window); switching it off, no longer requiring it, a new issuer or client, or a newly trusted ACR/AMR value also need a second super admin; audited **critical** with the previous configuration; secret never returned |
| `GET /api/v1/admin/access-requests` | any admin; a **read-only** administrator gets each requester's address masked (`j***@example.com`) and no note, `redacted: true` |
| `POST /api/v1/admin/access-requests/{id}/approve`, `/reject` | **ops_admin+** (audited); approve creates the organization with the requester as owner and takes **step-up** |
| `GET /api/v1/admin/settings/limits` | any admin (self-service default limits, configured sources) |
| `PUT /api/v1/admin/settings/limits` | **super_admin** + a fresh authenticator code; optimistic version (409); audited **critical** |
| `GET /api/v1/admin/tenants/{tenantId}/limits` | any admin (limits with origin, reason, end date and the limit after it, usage, denies, over-limit flag) |
| `GET /api/v1/admin/limits/without-previous` | any admin (temporary limits of every organization whose earlier limit is not known: name, limit and end date, no organization data) |
| `GET /api/v1/admin/tenants/{tenantId}/idle` | any admin (the organization's idle policy and stage) |
| `PUT /api/v1/admin/tenants/{tenantId}/idle/policy` | **ops_admin+** (turns the idle policy on or off; reason required both ways; audited high; `docs/architecture/idle-workspaces.md`) |
| `PUT/DELETE /api/v1/admin/tenants/{tenantId}/limits/{key}` | **ops_admin+** (audited high; a reason is required, an expiry is optional; only operator rows) |
| `GET /api/v1/admin/tenants/{tenantId}/modules` | any admin (each module's state; a deny's origin and reason) |
| `PUT/DELETE /api/v1/admin/tenants/{tenantId}/modules/{module_id}/deny` | **ops_admin+** + reason + a fresh authenticator code (audited high; a denied module keeps read access for 30 days) |
| `GET /api/v1/admin/settings/signup` | any admin |
| `PUT /api/v1/admin/settings/signup` | **super_admin** + a fresh authenticator code; optimistic version (409); audited **critical**; the other administrators are emailed |
| `GET /api/v1/admin/signup-events`, `/daily` | any admin; the sign-up feed holds email domains and network prefixes only (no address, name or account id; `docs/architecture/signup-activity.md`) |
| `GET /api/v1/admin/settings/signup-alerts` | any admin |
| `PUT /api/v1/admin/settings/signup-alerts` | **super_admin** + reason + a fresh authenticator code; optimistic version (409); audited **critical**; administrators are emailed |
| `GET /api/v1/admin/users` | **super_admin** |
| `GET /api/v1/admin/users/{id}` | **super_admin** |
| `PATCH /api/v1/admin/users/{id}` | **super_admin** + **fresh step-up** (audited with the optional reason; making or unmaking an active super admin needs a second super admin's approval; deactivating ends their console sessions in the same act) |
| `DELETE /api/v1/admin/users/{id}` | **super_admin** + **fresh step-up** (audited) |
| `GET /api/v1/admin/audit-logs` (+ `/stats`, `/{id}`) | any admin (readonly ok); the network address, user agent and request body of a row only for **ops_admin+** (by the administrator's own role), a read-only administrator reads action, actor, time and result |
| `GET /api/v1/admin/audit-logs/chain` | any admin (readonly ok); the administrators' audit chain state: row positions and ids that do not verify, no row content |
| `GET /api/v1/admin/target-mappings` (+ `/stats`, `/types`, `/{id}`) | any admin |
| `POST/PATCH/DELETE /api/v1/admin/target-mappings` | **super_admin** + step-up (`target_mapping.change`) + a `reason` (10 to 500 characters) in the JSON body of all three, kept in the audit row; rate-limited. A mapping decides which assets every organization's scans take or skip, so it is a platform-wide change |
| `GET /api/v1/admin/version-check/` | any admin (release feed status: newer releases, advisories affecting the running version; instance-level, no tenant data; `docs/architecture/version-check.md`) |
| `POST /api/v1/admin/version-check/import` | **super_admin** + **step-up** (offline import of the signed release feed file, verified like a fetched one; audited high) |
| `GET /api/v1/admin/tenants/{tenantId}/audit-chain` | any admin (classifies the organization's audit hash-chain; read-only) |
| `POST /api/v1/admin/tenants/{tenantId}/audit-chain/rebaseline` | **super_admin** + a fresh console TOTP code in the body (step-up; a wrong code counts toward lockout). Refused 409 when a break is unexplained or the chain changed since the reviewed classification. Audited high in `admin_audit_logs` and as `audit.chain_rebaselined` in the organization's log |

> The admin roster (`/admin/users`) is super_admin-only for reads as well as
> writes: it exposes admin emails and last-used IPs, so listing
> it is itself a privileged operation.

### SSO / identity-federation setup (platform administrator)

SSO **setup** for an organization (SAML, OIDC identity providers, verified
domains, SSO enforcement) is a platform-administrator operation: identity
federation is system-level configuration, so it lives only under the admin realm, `/api/v1/admin/tenants/{tenantId}/sso/*` (next section). The former
tenant-context routes `/api/v1/settings/{saml,identity-providers,verified-domains}`
and the `PLATFORM_ADMIN_EMAILS` flag that guarded them were removed; no tenant
role, however high, can reach SSO setup. The SSO **login** flow
(`/api/v1/auth/sso/*`, `/api/v1/auth/saml/{connection}/*`) is public and unchanged.

### Platform administrator identity (RFC-022, RFC-134)

A platform administrator is a `users` account linked to an `admin_users` row
(`admin_users.user_id`) that holds the role (`super_admin` > `ops_admin` >
`readonly`), the TOTP second factor and the admin audit trail. It signs in on the
console's own sign-in page: `POST /api/v1/admin/auth/login` (email and
password) and `POST /api/v1/admin/auth/mfa` open a console session. Rules:

- **One identity, two planes.** The account may be an ordinary member of
  organizations and sign in on the main site, where it acts with its tenant
  role only: no tenant gate, token claim or response reads or reveals the
  platform role. What keeps the two roles from meeting in one principal is
  the plane: the console accepts only its own opaque session (never a tenant
  JWT) and the tenant API only JWTs (never a console token).
- **Break-glass stays console-only.** A trigger refuses a membership for a
  break-glass administrator's account and refuses to mark or link an account
  that is a member as break-glass (SQLSTATE 23514, constraint
  `break_glass_console_only`, surfaced as 409).
- **No self-minted access.** Console paths that create a membership never
  reuse an existing account, and an administrator cannot approve an access
  request made with their own e-mail (403).
- **Password sign-in only.** A session created by SSO, SAML or a social provider
  cannot open the console, so no organization's IdP can authenticate an
  administrator.
- **TOTP always.** The `/login` session alone reaches nothing under
  `/api/v1/admin/*`; only a verified console session does (there are no
  admin API keys).
- Provisioning is `POST /api/v1/admin/administrators` (super admin), or
  `bootstrap-admin` for the first one and its break-glass backup. Rows without
  a `user_id` (former API-key identities) were deactivated by migration 000227.
- **Temporary password gate.** An account made by `bootstrap-admin` has
  `password_change_required` (an invited administrator chooses their own
  password and has no temporary one); a password-authenticated console session can then
  call only `GET /auth/validate` and `POST /auth/password` (403
  `PASSWORD_CHANGE_REQUIRED` otherwise).

#### Console security keys and recovery codes (RFC-078)

- **Relying party = the console origin** (`ADMIN_PUBLIC_URL`, default the
  origin of `APP_URL`). The RP ID is its host and it is the only accepted
  origin, so an assertion made on the tenant site or a look-alike domain is
  refused. Off (endpoints answer 403 `WEBAUTHN_UNAVAILABLE`) when no origin is
  configured.
- **Second factor.** The sign-in response lists `methods` (`webauthn`, `totp`,
  `recovery_code`, in that order). `POST /auth/webauthn/session/options` +
  `POST /auth/webauthn/session` and `POST /auth/recovery` complete a pending
  session (admin_mfa cookie) like `/auth/mfa`, with the same login rate limit
  and lockout counting. User verification is required; attestation is not
  requested; a counter that goes back refuses the assertion and is audited.
- **Step-up.** `POST /auth/step-up/webauthn/options` + `POST /auth/step-up/webauthn`
  open the session's five-minute step-up window; the protected action is then
  retried without a code (route-level and handler-level step-ups both honour
  the window).
- **Own factors only.** `GET /auth/factors`; register (`POST
  /auth/webauthn/credentials/options` takes the route-level step-up, the finish
  call completes that single-use ceremony), rename (step-up), remove (fresh
  step-up) and new recovery codes (step-up). Every query is keyed on the caller's administrator
  id. A super admin's reset-credentials removes keys and codes too.
- **Policy "require security keys"** (`/admin/settings/console-mfa`, super
  admin + a fresh step-up; audited critical with the value before and after). Turning it on needs a configured relying party and an
  actor with at least two keys and unused recovery codes. Under the policy an
  administrator holding a key cannot use TOTP (sign-in or step-up: 403
  `WEBAUTHN_REQUIRED`), a trusted platform-IdP MFA no longer skips the
  console factor, the last two keys cannot be removed, and a session of an
  administrator with fewer than two keys or no recovery codes reaches only the
  enrollment routes (403 `FACTOR_ENROLLMENT_REQUIRED`). Break-glass
  administrators keep TOTP.

#### Support access (RFC-063)

A platform administrator never holds standing access to an organization's
data. The only path is a **support grant**: an owner (with a recent
re-authentication) names one active `ops_admin` or `super_admin` by email,
for 1 to 72 hours, read-only, with a reason and the data scopes (`findings`,
`assets`). Owners and admins list and revoke grants under
`/api/v1/organization/support-access`; every member reads the active ones.

- The named administrator opens a support session from the console
  (`POST /api/v1/admin/support/grants/{grant_id}/sessions`, route-level
  step-up); the session is bound to that console session.
- Reads (`/api/v1/admin/support/sessions/{session_id}/…`) are resolved live on
  every request: open session, same administrator and console session, grant
  not revoked and unexpired (server clock), scope granted. Otherwise 403
  `SUPPORT_GRANT_REQUIRED`. There is no write route.
- Every read is written to the organization's audit log (`support.accessed`,
  actor `support:<email>`) and to the admin audit log before data is returned;
  if either write fails the read is refused.
- The read model selects an explicit column allow-list (no messages,
  snippets, descriptions, evidence, secrets or people), is scoped to the
  grant's organization, and hides private-program assets and their findings.
- The overview and finding rows carry only the granted scopes' parts: without
  `assets` there is no asset count and a finding row names no asset.
- Grant-bypass paths (RFC-063 section 11.5): the console user list, first owner
  create or recovery and identity provider creation do not need a grant. They
  write `admin_console.tenant_access` (stored actor `console:<email>`, not shown to the organization) to the
  organization's audit log and email its owners before running; a failed audit
  write refuses the use.

#### Break-glass administrators and the platform IdP (RFC-022 revision 4)

- **Platform IdP** (`platform_identity_provider`, one OIDC provider, not
  tenant-scoped) is the only IdP that can open the console, and only for an
  administrator that already exists: matched by bound (`iss`, `sub`), or on
  first sign-in by verified email, then bound. No JIT creation. The console TOTP
  is still required after it unless a super admin trusts specific `acr`/`amr`
  values. Organization IdPs still cannot open the console.
- **Require IdP** refuses the local password path (`/auth/login`) for every
  administrator except break-glass ones.
- **Break-glass** administrators are local `super_admin`s that can never be
  bound to the IdP (database `CHECK`), are exempt from "require IdP", and every
  sign-in is audited high + alerted (`alert=break_glass_sign_in` + email).
- **Invariant** (server-side, under an advisory lock): at least one active,
  linked `super_admin` who can sign in locally always remains — while "require
  IdP" is in force, at least one break-glass `super_admin`. Delete, deactivate,
  demote and unmark that would break it return 409, as does turning on "require
  IdP" without one.

### Organizations — platform admin cross-tenant (RFC-022 Phase 2)

Under the admin realm (console session), never tenant-permission
gated. Organization-scoped SSO routes reuse the tenant SSO handlers through
`AdminTenantScope`, which checks the organization exists, sets it as the request
tenant, and **clears the user id** (the principal is the admin identity, not an
organization member, and those handlers write `created_by` columns that
reference `users(id)`). Writes are
recorded in `admin_audit_logs`, and in the organization's own audit log with
`actor_email = platform-admin:<email>`, `actor_id` NULL and `actor_ip` the
resolved client IP (forwarding headers only from a trusted proxy). Both are
taken out when the organization reads its log, which says "Platform
administrator" ([spec](../specs/organization-log-names-no-administrator.md)). The
organization's log gets: `sso.saml_config_updated` / `_deleted`,
`sso.identity_provider_created` / `_updated` / `_deleted`,
`sso.verified_domain_added` / `_verified` / `_deleted` (severity high; written
by the SAML, SSO and verified-domain handlers), `tenant.settings_updated` for
SSO enforcement, and `user.created` for console-created users. Client secrets
and certificates are never logged — an IdP update records
`client_secret_changed`, a SAML save records the certificate's SHA-256.

| Endpoint | Required Role |
|----------|---------------|
| `GET /api/v1/admin/tenants` (+ `/{tenantId}`) | any admin (list filter `owner=none\|present`; other values 400; each row says whether limits apply). The list carries the owner count and, for **ops_admin+**, the owners' domains, never their addresses. The single organization view adds the owners' addresses for **ops_admin+** and is audited (`organization.view`). **Read-only** gets the owner count only, and no suspension reason (free text written by an administrator) |
| `POST /api/v1/admin/tenants` | **ops_admin+** + **step-up** (audited; creates the owner's account when `owner_email` has none) |
| `GET /api/v1/admin/tenants/{tenantId}/users` | any admin; audited `organization.users_view`; `readonly` gets counts by role only (`redacted: true`) |
| `POST /api/v1/admin/tenants/{tenantId}/users` | **ops_admin+** + **step-up**, **bootstrap only**: creates the first owner of an organization with no owner, active or suspended, nothing else (409 otherwise). With `"recovery": true`: **super_admin** only (403 otherwise), a `reason` of 10 to 500 characters (400; kept in the admin audit row) (the route's step-up confirms it), for an organization whose owners are all suspended (409 while one is active, and for 7 days after the platform blocked one, unless a second platform owner from before the block approved), link emailed only (400 without email). Audited in `admin_audit_logs` (`organization.user_create` / `organization.owner_recovery`) and the organization's audit log |
| `POST /api/v1/admin/tenants/{tenantId}/purge` | **super_admin** + **fresh step-up**, `reason` required (10-500); deletes the organization at once whatever its status; **critical** admin audit `organization.purge_requested` (written first; 503 and nothing deleted when it cannot be written) then `organization.purged`; 409 for the system organization. See `organization-deletion.md` |
| `POST /api/v1/admin/tenants/{tenantId}/suspend`, `/unsuspend` | **ops_admin+** + **fresh step-up**, `reason` required (10-500); **critical** admin audit `organization.suspended` / `organization.unsuspended` plus an entry in the organization's own log without the reason; 409 when already in that state or for the system organization. A suspended organization is refused to every credential (see "Organization suspension" below) |
| `GET /api/v1/admin/tenants/{tenantId}/sso/{saml,identity-providers,verified-domains,enforcement}` | any admin |
| `PUT/POST/PATCH/DELETE` on those SSO resources, and `PUT .../sso/enforcement` | **super_admin** + **step-up** (audited). SAML `PUT` and identity-provider `POST`/`PUT` on an organization **with an owner** only store a pending change (202) that an owner must approve; see below |
| `GET /api/v1/admin/tenants/{tenantId}/sso/changes` | any admin (what is waiting for the owner) |
| `GET /api/v1/admin/tenants/{tenantId}/sso/lock`, `GET /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off` | any admin (whether sign-in is locked; what turning a connection off would mean, in numbers) |
| `POST /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off`, `POST /api/v1/admin/tenants/{tenantId}/sso/lock`, `POST /api/v1/admin/tenants/{tenantId}/sso/unlock` | **super_admin** + **fresh step-up**, `reason` required. Takes effect without an owner; **critical** admin audit plus an entry with the reason in the organization's own log; every owner is told. 404 for another organization's connection. See "Turning a connection off at once" in `sso-authentication.md` |

Verifying an SSO domain reads other organizations' rows for the same domain
(`ListSSOClaims`): an SSO domain is claimed by one organization platform-wide
(`sso-authentication.md`, "Domain claims are exclusive"). Only the decision
leaves the service (409 "verified by another organization"); the other
organization is never named.

**First-owner bootstrap** (owner decision 2026-10-02, RFC-022 revision 5).
The platform administrator cannot put a person of its choosing into an
organization (its own account included, RFC-134): `POST /admin/tenants/{tenantId}/users` creates only
the first owner of an organization that has no owner, active or suspended (checked and
inserted in one transaction under a per-organization advisory lock, so two
requests cannot create two owners), and answers 409 once an owner exists — the
owner and its administrators add users themselves. The account is created
without a password; the owner sets one through a one-time link, so the
administrator never knows it and the owner's first sign-in is with a password
they chose. The link is **emailed when the organization can send email** and is
then never returned (a failed send reports `email_failed`; the owner uses
forgot-password). Only when email cannot be sent at all is `setup_token`
returned once: there is no other way to reach the new owner, and nobody in the
organization can invite them yet. The same delivery rule applies to the owner
created with `POST /admin/tenants`. Each is written to the organization's audit
log (`user.created`, `bootstrap_owner: true`, stored actor `platform-admin:<email>`).

**Owner recovery** (RFC-022 revision 7). A suspended owner still owns the
organization, so the bootstrap is refused. When every owner is suspended, a
**super_admin** may send `"recovery": true` to create a new owner. Other
console roles get 403, an active owner means 409, an owner the platform blocked
less than 7 days ago means somebody else who was a platform owner before the block
must approve (428; 409 `OWNER_BLOCKED_RECENTLY` when there is nobody), and an organization that
cannot send email gets 400. The link is emailed only, never returned. It is
audited as `organization.owner_recovery` (admin log, high, refusals included)
and as `user.created` with `owner_recovery: true` at critical severity in the
organization's log.

**SSO changes wait for an owner** (owner decision 2026-10-02, RFC-022
revision 8). A platform administrator who could set an organization's SAML
certificate or OIDC client could sign in as any of its members, so on an
organization that has an active owner those writes are stored in
`sso_pending_changes` and the live config is untouched until an owner decides:

| Endpoint | Required Role |
|----------|---------------|
| `GET /api/v1/tenants/{t}/settings/sso/changes` | **owner** (`RequireTeamOwner`) |
| `POST /api/v1/tenants/{t}/settings/sso/changes/{id}/approve` | **owner** (`RequireTeamOwner` + the service re-checks active ownership in the database); applies the change and marks it approved in one transaction; audited `sso.change_approved` |
| `POST /api/v1/tenants/{t}/settings/sso/changes/{id}/reject` | **owner** (same gates); audited `sso.change_rejected` |

Administrators, members and viewers of the organization get 403; an owner of
another organization gets 404 (the change is looked up in the caller's
organization) or 403 (naming the other organization fails the ownership
check). An expired change (7 days) answers 410; one already decided or
superseded by a newer submission answers 409. Every active owner is notified
in-app (`sso_change_pending`) and by email when SMTP is configured, without
secrets. **Bootstrap exception:** an organization with no active owner gets the
change applied directly. Deletes, SSO enforcement and verified domains are not
gated (none adds a way in).

**Tenant-side counterparts:**
- `PATCH /tenants/{t}/settings/security` refuses `sso_enforced` with 403.
  Enforcement is set only through `PUT /admin/tenants/{tenantId}/sso/enforcement`,
  which keeps the "usable SSO path required" guard.
- With the `admin_only` sign-up policy in force (always under the default
  `SIGNUP_MODE=disabled`, and under `domain`), both self-service creation paths
  (`POST /api/v1/tenants` and `POST /api/v1/auth/create-first-team`) return
  403. Only `POST /admin/tenants` (and `bootstrap-admin -org-*` at install)
  creates organizations. The mode is published
  as `tenant_creation_mode` on the public `GET /api/v1/auth/providers`.

### Metrics Endpoint (`GET /metrics`)

`/metrics` (Prometheus) is **not public by default**. It is gated by
`MetricsConfig`:

| `METRICS_PUBLIC` | `METRICS_TOKEN` | Behavior |
|------------------|-----------------|----------|
| `false` (default) | set | Requires `Authorization: Bearer <token>` (or `X-Metrics-Token`). Missing/wrong → 404 |
| `false` (default) | empty | Endpoint disabled (fail closed, 404) |
| `true` | — | Open, no auth (legacy; use only when firewalled to an internal scrape network) |

`/health` and `/ready` remain public. Configure the scraper's bearer token to
match `METRICS_TOKEN`.

## Pentest campaign roles

Inside the pentest module, campaign membership decides who sees a campaign
(non-members get 404; admins see every campaign of their organization). Every
`/pentest/campaigns/{id}/*` route first finds the campaign in the caller's
organization: another organization's campaign, an unknown id or a malformed
id answers 404 for everyone, organization owners and admins included, never
an empty list or zero counts. Each member has one role. The team is the
people added by name plus the current members of user groups added to the
campaign (a group holds any role but lead); a person on the team more than
once gets the highest role, and every reader resolves the team through the
`pentest_campaign_access` view
([pentest-campaign-team.md](pentest-campaign-team.md)). Adding, changing or
removing a group needs what adding a person needs (`pentest:campaigns:write`
and the lead role):

| Role | Reads | Writes |
|---|---|---|
| lead | everything in the campaign | campaign, team, status, findings, retests, reports, which methodology checklists run (add, remove, upgrade) and their results |
| tester | everything in the campaign | creates findings; edits, changes status of and retests own or assigned findings; evidence on those; checklist results |
| reviewer | everything in the campaign | status, edits and retests on any finding (no delete) |
| observer | everything in the campaign | nothing |
| client | the campaign, its team, the findings **published** to them and its **delivered** reports | nothing |

Organization admins see every campaign of their organization, but act on a
campaign through their campaign role: an admin who is a client, observer or
tester on the team is treated as one. An admin who is not on the team keeps
an organization override for finding changes (the role and ownership rules
are not applied; each such change is in the audit log with
`admin_override`). The campaign lock (completed, canceled, archived) applies
to everyone, admins included; only the campaign lead changes the phase, which
is also how a lock is lifted (an admin adds themselves as lead first, which
the team audit records).

A finding is published to the client once a reviewer or the lead confirms
it, and stays published when it later moves on (in progress, fixed, retested,
closed as a false positive or accepted). A draft, a finding in review, and a
finding decided before it was ever confirmed (rejected as a false positive,
accepted or marked a duplicate straight from draft or review) stay with the
team. The one rule is `campaignaccess.PublishedToClientSQL`: not a draft or in
review, and either in a status reached only through confirmed or with a
recorded move to confirmed in the finding's status history
(`finding_activities`). Every client read below applies it, and a finding it
leaves out answers 404 exactly like a finding that does not exist.

A client reads the campaign's stats (`GET /pentest/campaigns/{id}/stats`)
counted over the findings published to them only (and their retests); the campaign's own finding counts and progress stay
hidden from a client (they include unpublished work). A client gets no other
campaign-wide read: no exports, no campaign attachments and no
report-writing (MCP) tools. Of the reports, a client lists, reads and
downloads the delivered ones only (stored snapshots, without their
generation options; downloads audited), never generates one on the fly.
Each stored report records the findings it contains, and delivery is refused
(409) unless every one of them is published to the client at that moment; a
report delivered before reports recorded their findings is shown to a client
only when its options asked for published statuses only (no
`include_unpublished`, no draft, in review, false positive, duplicate or
accepted in `statuses`). Of the retests, a client sees each result and its
date, never the testers' notes, evidence or identity, and never retest
evidence files. Every surface that lists or reads pentest
findings (campaign list, the pentest findings list, the generic findings
list and groups, single-finding reads, retests, evidence) applies the same
rule in SQL or in `ResolveCampaignRoleForFinding`. A client does not read
the campaign's checklists either (tester notes are internal); reports carry
only checklist coverage counts and failed item titles.

### The asset risk score

The risk score of an asset counts the published pentest findings of every
campaign, also for people outside the campaign. This is on purpose:

- One asset has one score. Two scores, depending on who looks, would make
  every list, report and discussion disagree.
- The owner of an asset must know that it is at risk. A score that is too low
  for the owner is the worse mistake.
- A person outside the campaign can learn from it only that something
  published exists that they may not open: no title, number or campaign.
  Drafts and findings in review never count.

`GET /api/v1/assets/{id}/risk` and the page say so when it applies
(`counts_hidden_findings`). Finding counts and named evidence say more than a
score, so they follow the campaign rule everywhere.

### Pentest findings on the shared finding surface

A pentest finding usually has no inventory asset (its targets are free text),
so the asset data scope cannot decide who sees it. For `source = pentest`,
campaign membership replaces the data scope on `GET /findings/{id}`, its
comments, comment reactions, activity, the live `finding:{id}` channel and the
MCP per-finding tools and prompts: the team sees every finding of its
campaign, a client the ones published to them, anyone else gets 404; admins pass.

The same rule is enforced in `middleware.DataScopeGuard` for **every** route
under `/findings/{id}/**`, not only the ones above. In the server the guard's
first question is `Enforcer.AssertFindingCampaign`, part of the interface it is
built from, and its finding check is then the finding service's
`AssertFindingAccess` (pentest findings by campaign, others by data scope), or
the task-owner relation on a route of the fix workflow, which never holds a
pentest finding. The routes covered: AI triage (latest, history,
a result by id, and sending the finding to the model), approvals, ticket
links and holds, the priority explanation and any route added later. A
non-member, a client on a finding never published to them, or a non-admin on a pentest
finding without a campaign gets 404 before the handler runs. A lookup error
denies. The bulk AI triage request applies the rule to each finding it names
(reported as "finding not found"), and so does a triage result read by its
id. Approvals follow their finding outside `/findings/{id}` too: the
`/approvals` list (rows and per-status counts) keeps a pentest finding's
approvals for its campaign team (a client: findings published to them), and approve,
reject, cancel, remind, self-approve and the group-exception decisions refuse
a caller who cannot open the finding with 404.

Comments on a pentest finding carry a visibility (migration
`002072_finding_comment_visibility`):

| Who | Writes | Reads |
|---|---|---|
| lead, reviewer, org admin | team-only by default, or client-visible on request | every comment |
| tester, observer | team-only (asking for client-visible is 403) | every comment |
| client | client-visible only (asking for team-only is 400) | client-visible comments only |

- **Writing as a client.** Clients (usually org viewers, without `findings:comment`) post through `POST /api/v1/pentest/findings/{id}/comments` (`pentest:findings:read`, pentest findings only), and edit or delete their own comments and react through `PUT|DELETE /api/v1/pentest/findings/{id}/comments/{comment_id}` and `POST|DELETE /api/v1/pentest/findings/{id}/comments/{comment_id}/reactions` (emoji in the body, or `?emoji=` to remove; same gate). These routes authorize by campaign role, for every member: the finding must be a pentest finding the caller reaches, the comment must belong to it, and a client reaches client-visible comments only (anything else 404); only the author edits or deletes (403). The web console uses them for every member on a pentest finding.
- **What the client never receives.** Team-only comments, the activity derived from them, the team's activity (assignment, triage, evidence, approvals) and the team's change details (reasons, notes, source metadata). This holds for the comment list, the activity feed (filtered in SQL, trimmed in the handler), the live channel (team members only), notification previews and MCP.
- **MCP.** `add_finding_comment` takes `visibility` (team by default). The application has to name `client` where the client will read the comment; where the person is asked, the page states it. Clients do not hold `findings:comment`, so they cannot write over MCP. The comment's activity records `source = mcp` and the AI client's name.

### Reads that join findings

Any read that shows a person findings other than the one requested (titles,
ids, samples, counts) applies the findings list's two rules in SQL through
one helper, `findingVisibleCond` (`internal/infra/postgres/finding_visibility.go`):
the caller's data scope over the finding's asset and assignee, and the pentest
member rule for the finding viewer the service records
(`Enforcer.WithFindingViewer`). With no viewer recorded, a read that has a data
scope falls back to the scope's user (fail closed). Where the rows are assets
(affected assets of a CVE, asset group members), the asset scope stays and only
the pentest rule (`findingViewerCond`) is added. This covers the IOC match
lists, the risk explanation's top findings, the affected assets of a
vulnerability, the catalog's reported-CVE stubs, asset group findings and
counts, same-issue groups, attack path findings and detections. Linking an
indicator to a finding (`POST /api/v1/iocs`, `source_finding_id`) requires a
finding the caller may see (data scope and campaign), else 404.

`TestFindingReads_UseTheVisibilityRule` lists every function of the postgres
package whose SQL reads `findings` and fails unless it uses the helper (or a
scope helper and a pentest helper) or is in its reviewed list with a reason;
the list only shrinks.

The organization's checklist templates (RFC-087) are read by anyone with
`pentest:campaigns:read`; creating, importing, editing and archiving them
needs `pentest:checklists:manage` (owners and admins by default).

## Organization access policy (RFC-025)

Two per-organization policies (`Security.AllowedDomains`, `Security.IPWhitelist`,
owner-managed) are enforced, not just stored. See
[user-onboarding.md](./user-onboarding.md).

- **Allowed email domains** gate every way into the organization: invitations
  (create and accept), invited registration, administrator-created users,
  SCIM provisioning, and SSO just-in-time provisioning.
- **IP allowlist**: `middleware.IPAllowlistGate` runs on every user-token
  request (in `buildBaseMiddlewares` for the token's organization and after
  `RequireMembership` on `/tenants/{tenant}` for the URL organization), and on
  every tenant `oct_` API-key request on the REST API. Not applied to sensor
  keys, the MCP endpoint, the admin console, or public routes. 403 `IP_NOT_ALLOWED`; lookup errors fail closed; client IP from
  `httpsec.ClientIP` (trusted proxies only).
- **Self-registration** (`POST /auth/register`, a first social sign-in) is off
  unless the sign-up policy is `self_service`; a pending invitation for the same
  email opens it for that person only (`signup.Admit`, user-onboarding.md).

## Data scope (Layer 2: access groups)

Scans act on assets, so the data scope also limits scan targets: a restricted
member scans only assets in their scope, and an unrestricted actor's free-text
targets must match a scope target (decision D9). See
[active-probe-gate.md](active-probe-gate.md#act-scope-who-may-scan-what).

Scope targets and exclusions are listed to everyone with `attack_surface:scope:read`
(a private program's targets only to its members). Changing an existing one needs its
whole reach in the caller's data scope: one exact hostname or address that matches at
least one asset, and they see every asset it matches. Anything broader, and an exact entry
that matches nothing yet, needs access to all assets and answers 403
`SCOPE_ENTRY_NEEDS_FULL_ACCESS`, also for whoever created it. A member may still correct a
target they requested while it waits for approval, or delete it to take the request back.
Rules: RFC-054 §20.3 (`internal/app/scope/entry_reach.go`).

Naming a network as the organization's (`POST /api/v1/easm/network-seeds`,
`POST /api/v1/easm/suggestions/networks/ours`) needs access to all assets besides
`attack_surface:scope:write` (403 `NETWORK_NEEDS_FULL_ACCESS`): a network seed decides which
addresses join the scope by themselves. Removing one (`DELETE
/api/v1/easm/network-seeds/{id}`) needs the same access besides `attack_surface:scope:delete`.
"Not ours" (`POST /api/v1/easm/suggestions/networks/not-ours`) and taking it back need the same
access besides `assets:write`: the question is then closed for everybody. `GET
/api/v1/easm/suggestions` and `GET /api/v1/easm/network-seeds` say whether the caller has it
(`can_answer_networks`). Marking single addresses not ours (`POST
/api/v1/easm/suggestions/addresses/reject`) follows the caller's data scope.

A CI trust configuration puts the projects it accepts into scope by itself. Only
administrators change one: `scans:ci:write` cannot be given to a custom role. Deleting or
disabling one, removing repositories from it, no longer letting it manage scope and blocking a
project it accepted take entries out of scope, so each needs access to all of those entries;
the check runs before anything is saved. An API key never has access to all assets: it is
refused with 403 `SCOPE_ENTRY_NEEDS_FULL_ACCESS`, and the message says that an administrator
does it in the console.

Permissions decide what *kind* of thing a member may do; the data scope decides
*which* assets — and so which findings, exposures and other asset-bound rows —
they may see and change. Scope rows live in `user_accessible_assets`, computed
from exactly three sources:

| Source | Managed with | Rows |
|---|---|---|
| **Group assignment**: the assets assigned to the user's active groups | `team:groups:write` (Groups → Assets, scope rules, or a *group* owner on an asset's Owners tab) | `asset_owners` rows with `group_id` × `group_members` |
| **Explicit grant**: one user, one asset | `team:groups:write` (`/api/v1/assets/{id}/access-grants`); a member without full data access who creates an asset gets one automatically (source `creator`) | `asset_access_grants` (migration `000372`) |
| **Ownership**: a `primary` or `secondary` *user* owner set by a person | `team:groups:write` on top of `assets:write` / `assets:delete` (an asset's Owners tab) | `v_asset_owner_scope` (migration `003053`) |

**Asset groups named by a scan**: creating, importing or changing a scan, and
the routing, workflow and approval previews, accept only an asset group the
caller can read (`scan.Service.RequireReadableGroup`). Any other id is answered
like one that does not exist: 404, and the approval preview leaves it out. A
group already on the scan stays when the scan is saved again. API keys follow
their own data scope.

**Approving a scan** needs sight of every target of the request at that moment
([scan-approval.md](scan-approval.md)); rejecting does not. Which target names
a reader is shown is in [scan-run-names.md](scan-run-names.md).

**Private program assets** (RFC-065 §15.3): the program-only assets of
private bug-bounty programs, and their findings, are seen only by the
programs' members and the organization's owners. An administrator or
full-data role who is neither gets `DataScope{Unrestricted: true}` from the
enforcer (only while something is hidden from them; otherwise `nil` as
before): every asset of the tenant but the hidden ones. `dataScopeCondAt` /
`filterspec.ScopeSQL` add `filterspec.NotHiddenSQL` to every scoped read
(restricted scopes too), the id checks (`AssertAsset`, `AssertFinding`,
`Filter`) use the same rule, and acting (`CanActOnAssets`, `Delegable`)
stays unrestricted. `Caller.IsOwner` (and `SetOwnerLookup` outside a
request) decides who is an owner; `ResolveActing` keeps it only when the
acting user is the request's caller. Program system tags shown to, or
matched by the tag filter of, a non-owner are derived only from programs
not hidden from them (`filterspec.ProgramHiddenSQL`, the one "program
hidden" predicate). Notification pushes for a hidden asset reach only
owners and the program's members.

Every reader applies this rule whenever the scope is not `nil`, never only
when `scope.Restricted()`: an `Unrestricted` scope still filters. The
readers that read an asset outside the route guard follow it the same way:

- One by-id asset reader, `AssetService.GetAssetInCallerScope` (the enforcer's
  `AssertAsset`, 404 otherwise, fail closed without an enforcer): the asset
  page, the certificate panel's endpoints on the attribution page,
  `POST /assets/bulk/sync` and the risk explanation. The older check on scope
  rows alone (`CanAccessAsset`) is removed.
- Asset-group membership history, the source precedence preview
  (`POST /organization/settings/asset-reconciliation/preview`: an `asset_id`
  the caller may not see is 404, the organization-wide preview counts only
  visible assets), the assignment rule test (`POST /assignment-rules/{id}/test`),
  the scope join counts and a finding's comment reactions.
- `GET /me/assets` lists the caller's scope rows without hidden assets, one
  page at a time (`page`, `per_page` up to 500, `has_more`).
- An automatic merge (canonical names, repository identity) never merges two
  assets that differ in private program confidentiality (the program-only
  flag, or the private programs of a program-only asset): it raises a
  duplicate review (`reason = program_scope`) for a person. The merge log
  records the private programs that hid a merged asset
  (`asset_merge_log.merged_hidden_programs`) and names that asset only to
  owners and those programs' members.

**Owning an asset grants view of it** (owner decision 2026-10-19, which
replaces O1). A user named `primary` or `secondary` owner **by a person**
(`assignment_source = 'manual'`) has the asset, and so its findings,
exposures and every other asset-bound row, in their data scope: the same
`user_accessible_assets` rows every scoped read (lists, by-id routes,
dashboards and their facts, exports, MCP tools, notifications) already uses.
Ownership adds no permission: what the owner may do on the asset is what
their role allows on any asset in their scope (a viewer owner reads only).
Not granting: `stakeholder`, `informed` and `regulatory` owners, and owners
matched from `owner_ref` (data from a source or an import, so a source can
never widen a member's view). The rule is one SQL view,
`v_asset_owner_scope`, mirrored by `accesscontrol.UserOwnerGrantsScope`; an
`asset_owners` trigger recomputes the affected (user, asset) row on insert,
delete and on a change of user, type or source, in the same transaction, so
an ex-owner loses the asset at once (unless a group or a grant still gives
it). The user must be an active member of the asset's organization. Naming,
re-typing (into or out of `primary`/`secondary`) or removing such an owner
changes who can see the asset, so it needs `team:groups:write` like a group
owner or an access grant, refuses self-designation for a non-administrator
(as an access grant refuses a self-grant), and is audited as
`asset.access_granted` / `asset.access_revoked` with `source=ownership`. A
group owner remains the group's assignment, which is why adding or removing
one needs `team:groups:write` on top of `assets:write`/`assets:delete`.

**Being assigned grants view of the assigned item** (owner decision
2026-10-19). Unlike ownership this is per item, not per asset, so it is not a
`user_accessible_assets` row:

- The **assignee of a finding** (`findings.assigned_to`) sees that finding:
  the findings list, stats, groups and export (`filterspec.AssigneeScopeSQL`,
  registry field `ScopeAssigneeSQL`), the by-id routes
  (`DataScopeRepository.FindingIDsInScope`, `Enforcer.FindingInScope`) and
  the bulk paths (`Enforcer.FindingFilterForCaller`). Never the asset (its
  page stays 404) nor the asset's other findings, never a finding on a
  private program asset hidden from them, and pentest findings keep their
  campaign-membership rule. Dashboards and their facts stay per asset scope.
  They **may work on that finding**, by id as in bulk, through one rule
  (`assertMayWorkOn` and `findingsMayWorkOn`): the reads about it (status
  moves, verification plan, comments, evidence, review flags, "Kept open",
  approval policy, duplicate candidates; the candidates come from the asset,
  so an assignee without it gets none), changing its status (REST and MCP),
  asking for a false positive or an accepted risk (also in bulk dismiss, and
  decided at once where the organization allows one person and the role
  approves), adding evidence to it, reacting to its comments, and editing or
  deleting their own comment (only the author may). The role decides which of
  these, and which moves: being assigned grants no permission. Moving a fix
  applied finding to resolved is a status change, so it follows the role.
  These still need the asset: deleting the finding, marking a duplicate,
  assigning it, group approval (a bulk dismiss leaves out a finding that
  needs a second person, as `needs_own_request`), `POST /verify`, the verify
  and reject-fix actions, tags, severity, the bug bounty report, "Kept open"
  and review decisions, deleting evidence, and uploading or removing its
  files. A former assignee has nothing.
- The **assignee of a remediation campaign** (`remediation_campaigns.assigned_to`)
  sees the campaign and the findings it tracks (list, counts, the campaign's
  findings page), not other findings, and not on hidden assets. The wider
  view of the campaign's findings applies only when someone else with full
  data access created the campaign: its filter is evaluated live, so a
  campaign a restricted member created (and assigned to themself or a
  colleague) shows its assignee only the findings in the assignee's own
  scope. Changing the campaign still needs every one of its findings in
  their own scope.

- The **owner of a remediation task** (`remediation_tasks.assignee_user_id`,
  or an active, unexpired member of `assignee_group_id`) sees exactly the
  task's active primary findings while the task is live (open, in progress,
  verifying, on hold) and the finding's asset is not hidden from them
  (`filterspec.TaskOwnerFindingSQL`; `DataScopeRepository.FindingIDsOwnedViaTask`).
  It is computed on every read, nothing is stored: it ends when the owner
  changes, the finding leaves the task, the task closes, or the team
  membership ends, expires or is suspended. It covers the task's own views
  (members, counters, filters), the by-id routes of the fix workflow (reads,
  comments, status change, manual evidence, proof-of-fix and retest
  requests; `middleware.fixWorkRoute`, flagged with `shared.WithTaskOwnerView`
  and re-checked by the services), the fix-claim ownership (`FixAppliers`),
  and the bulk status path for the fix moves only. A status change through
  the relation is limited to confirmed, in progress and fix applied
  (`TransitionFacts.TaskOwnerOnly`, block `not_in_scope`) and is audited
  `remediation_task.owner_moved_finding`. Everything else (false positive,
  accepted risk, resolve, severity, classify, tags, assign, approvals,
  tickets, delete, the findings list, export and dashboards) still needs the
  finding in the actor's own scope. Pentest findings keep their
  campaign-membership rule; an API key never gets the relation.

What the assignee may do on it is their role's. The view is computed from the
assignment on every request, so unassigning removes it at once; assignments
are recorded in the finding activity and the campaign audit. The
organization comes from the caller (an assignee row of another organization
never matches), and a request without a user (an organization API key) is
nobody's assignee.

**The creator sees what they created.** `POST /api/v1/assets` by a caller
whose scope is restricted (a member without full data access, or an API key
bound to such a user) adds an explicit grant for the caller with source
`creator`, audited `asset.access_granted`. Creating never merges into an
existing asset (a duplicate is a 409), so the grant only ever covers the new
asset. Callers who see every asset get no grant; a request without a user
(an organization API key, ingest) gets none.

| Route | Gate |
|---|---|
| `GET /api/v1/assets/{id}/access-grants` | `team:groups:read` + data scope on the asset |
| `POST /api/v1/assets/{id}/access-grants` (`{"user_id"}`) | `team:groups:write`; the asset and the user must belong to the caller's organization (404 otherwise, the same answer for both); 403 when the user is the caller (no self-grant, so access held through a group cannot be turned into a personal grant before leaving it); 409 when the grant exists; audited `asset.access_granted` |
| `DELETE /api/v1/assets/{id}/access-grants/{grant_id}` | `team:groups:write`; the grant must be on that asset of the caller's organization (404); audited `asset.access_revoked`. The user keeps the asset only if a group still holds it |
| `POST /api/v1/assets/{id}/owners` with `group_id` · `DELETE /api/v1/assets/{id}/owners/{id}` of a group owner | `assets:write` / `assets:delete` **and** `team:groups:write` (403 otherwise) |
| `POST /api/v1/assets/{id}/owners` with `user_id` and type `primary`/`secondary` · `PUT …/owners/{id}` moving a user owner into or out of those types · `DELETE …/owners/{id}` of such an owner | `assets:write` / `assets:delete` **and** `team:groups:write` (403 otherwise); 403 when a non-administrator names themself; audited `asset.access_granted` / `asset.access_revoked` |
| `POST /api/v1/groups/{g}/assets` · `/assets/bulk` · scope rules | `team:groups:write`; the group must be in the caller's organization, and each asset must be a live asset of the **group's** organization. A single assign answers 404 for a foreign, deleted or unknown asset id alike; a bulk assign counts them as failed |

**You can only hand out scope you hold** (owner decision D13, research doc 15
L-09). A custom role with `groups:write` / `groups:members` (a "team lead")
could otherwise widen anyone's scope, their own included:

| Change | A caller whose own scope is restricted |
|---|---|
| `POST /groups/{g}/assets`, `/assets/bulk` | only assets in their scope; another asset answers 404 (bulk: counted as failed) |
| `POST /groups/{g}/members` | only when every asset the group holds is in their scope (403 otherwise); never themselves: joining a group needs full data access (admin or a `has_full_data_access` role), 403 otherwise |
| `PATCH /groups/{g}/members/{u}` (move or clear the end date) | as for adding the member: the whole group in their scope, never their own membership; on the security pool group a recent step-up, since keeping the end date keeps that member able to sign off decisions |
| `DELETE /groups/{g}/scope-rules/{r}` | only when every asset the group holds and every asset the rule assigned is in their scope (403 otherwise); the scope rows are rebuilt for the rule's organization only |
| `POST/PUT /groups/{g}/scope-rules` | refused (403): a rule adds every matching asset, now and later, so it cannot be capped when it is written |
| `PUT /groups/{g}` with `is_active` (switch a team on or off) | the whole group must be in their scope, the security pool group needs step-up (as for delete). Switching a team **on** also re-grants its bound roles, so it is treated as a grant: each bound role passes the binding ceiling, a privileged role needs the owner plus step-up, and a member cannot revive their own team unless they are the owner or hold full data access. Every flip, and a group delete, drops the members' cached permissions |
| `/assets/{id}/access-grants`, a group owner on `/assets/{id}/owners` | already limited to assets the caller sees (route guard on `/assets/{id}`) |

**Counts follow the reader.** For a caller restricted to their scope rows,
these counts cover only the assets they can see: `asset_count` on `GET
/groups`, `asset_count` / `finding_count` / `critical_finding_count` /
`avg_risk_score` on business units (the stored rollups stay organization-wide
and are replaced in the response), the asset, crown-jewel and in-business-unit
counts of `GET /scoping/summary`, `asset_breakdown` and `risk_score` of `GET
/attack-surface/stats`, and the exposure-chain `summary` (recomputed from the
chains the caller may see), and the business service and business unit totals
of `/scoping/summary` (only the visible ones, below). Counts that stay
organization-wide, because they count configuration and expose no asset name or
id: the boundary, attacker profile, threat model and cycle totals of
`/scoping/summary`, the attack-path `summary`, and threat-model rollups.

**Visibility of groups, units and services** (research/233 D4). The names,
descriptions and owners of asset groups, business units and business services
describe the organization, so a caller restricted to their scope rows sees one
only when it touches their scope:

| Container | Visible to a restricted caller when |
|---|---|
| Asset group | one of its live members is in their scope, or an active `asset_group_match` scope rule of an active team they are a current member of names it (an empty group named by the rule stays visible to that team) |
| Business unit | the unit, or a unit below it in the hierarchy, holds a live asset in their scope, added to it or through an asset group linked to it; the ancestors of a visible unit are visible, so the tree stays connected |
| Business service | it links a live asset in their scope |

Anything else is absent from the list, search and stats, the totals count only
the visible rows (nothing reports how many are hidden), and a read by id
answers 404, as do a group's members and findings and a service's assets. A
write answers 404 the same way, except on a container with no asset at all (one
the caller just created; for a business unit also no unit below it, since a
unit's criticality reaches the assets of the units below), which stays
writable so it can be filled; a business
unit cannot be placed under a parent the caller cannot see. The business unit
typed on an asset group links the group only to a unit the caller already sees:
the link makes the group's assets members of the unit and so shows it, and
without this rule typing a name would open any unit. A hidden name gives what
an unknown one gives, the text without a link; an edit that leaves the text
alone keeps the link. For the same reason the members and the rule of a group
linked to a unit the caller cannot see are not theirs to change (403, on every
way of adding assets: by id, a pasted list, a filter or a rule). A caller
fills an empty unit when they see the units above it. The owner email of
a group, unit or service is shown only to an owner, administrator or full-data
reader; a restricted caller's edit keeps the stored value. The predicates live
in `pkg/filterspec/visibility.go` and are applied in SQL. A member with no
scope row sees no group, unit or service.

**Team membership end dates are read at scope time.** A membership whose
`expires_at` has passed grants no data scope even before the expiry
controller deletes the row: the scope refresh functions skip expired
memberships (migration `002903`), the same rule team roles already follow.
Objects that feed the risk of the assets they link follow the same rule
(`Enforcer.RequireActOnAssets` / `RequireActOnFindings`): linking an asset or
finding to a **compensating control** admits only ids the caller can see (404
for the whole request otherwise, no existence oracle); updating, deleting or
recording a test on a control, and updating or deleting a **business service**,
need every linked asset and finding in the caller's scope (403 otherwise; an
unknown id, or one of another organization, answers 404, and links that cannot
be read refuse the change). A business service's `asset_count` counts only the links in the caller's scope.

"Restricted" is the enforcer's decision (`Enforcer.Delegable`): an admin, a
full-data role and an internal call are unrestricted. `POST /groups/{g}/members` also refuses
(404) a user who is not a member of the organization (L-14).

**Group asset rows are same-tenant only.** `asset_owners` has no `tenant_id`,
so every insert path (`CreateAssetOwner`, the bulk and scope-rule inserts) is an
`INSERT … SELECT` joined to the asset's tenant, every read of a group's assets
joins the asset to the group's tenant, and the access-refresh functions only
materialize assets of the group's tenant. Trigger `asset_owners_same_tenant`
(migration `000455`) refuses a cross-tenant group row from any writer, and the
same migration removed any such row written before (research doc 15, L-01).

**Every route has a data-scope class** (research doc 15 P1-3,
`tests/unit/route_scope_classification_test.go`). `dataSurfaceRegistry`
classifies each route by its longest path prefix: `scoped` (asset-derived rows
limited to the caller's scope), `partial` (rows scoped, some counts
tenant-wide), `gap` (asset-derived and not yet scoped; the note cites the
research finding that tracks it), `separate` (another access model, e.g.
pentest membership), `config` or `system`. A new route without a class, a
stale entry, or a gap without a tracking reference fails CI. When you add a
route, classify it there in the same PR; when you close a gap, move its entry
to `scoped`.

**Who is restricted:**

| Caller | Sees |
|---|---|
| Owner / admin (`IsAdmin`) | everything in the tenant |
| A user holding a role with `has_full_data_access` (the system Owner and Administrator roles, or a custom role such as a "Global Reader") | everything in the tenant, whatever their group rows; **not** through an API key |
| Internal calls with no user (jobs, sensors, ingest) | everything in the tenant |
| Member with ≥ 1 scope row | only their in-scope assets |
| Member with no scope row | **nothing**, in every organization |
| Request caller that is not an administrator and has neither a user nor an API key | refused: the list compiler (`datascope.ListActor`, like the query engine) never reads such a caller as an internal call |

The resolver answers with an explicit kind (`datascope.ResolveForKind`): `ResolutionScoped` (a scope applies), `ResolutionUnrestricted` (owner, administrator or full-data role holder: no scope, by right) or `ResolutionNone` (nothing resolved). Request paths that must fail closed (`ListActor`, the query engine) refuse `ResolutionNone` and never read a nil scope alone as unrestricted.

**Full data access is the Layer 2 bypass** (owner decision D3, research doc
15 L-11). `roles.has_full_data_access` used to be stored, shown in the role
editor ("Access all data regardless of group membership") and guarded on
grant, but nothing read it. Now `datascope.Enforcer.ResolveFor` checks it
(`DataScopeRepository.HasFullDataRole`, one indexed query per resolve) before
the scope rows, and the older list paths (asset list, stats and facets,
finding list and stats, asset and finding by id) use the same decision
through `Enforcer.FullData`. A lookup error restricts. A request made with an
API key never gets full data from its holder's role; a dedicated full-data key
is future work (research doc 15, §5.7). Granting the flag is capped by the
grant guard (you cannot give what you do not hold). A view-only level is part
of the view/act work (P2).

**No "see everything" mode** (owner decision D2, research doc 15 L-04; owner
signoff 2026-10-04 to finish the retirement). A member with no scope row and
no `has_full_data_access` role sees nothing, everywhere: lists, searches,
counts, exports, dashboards, reports, notifications and WebSocket channels,
and every by-id read answers 404. There is no per-organization switch back.

- Before, `tenants.members_without_group_see` (migration `000247`) let an
  organization show such members **everything** (fail-open; every
  organization created before `000247` started that way). In fail-open
  organizations a member who lost their last scope row (a tag change, an
  emptied group, a deleted asset) silently widened to the whole tenant.
- The enforcer, the older list paths (asset list, stats and facets, finding
  list, search and stats, finding groups) and the real-time push recipients no
  longer read the column: the SQL predicate is always
  `asset_id IN (SELECT asset_id FROM user_accessible_assets …)`, and a user
  scope without a tenant matches nothing. The `NOT EXISTS … OR` bypass, the
  per-tenant policy cache (which also treated a read failure as
  `everything`) and `DataScopeStrict`/`ScopeStrict` are gone.
- An unparseable acting user on the finding list or stats is refused instead
  of falling through to tenant-wide results.
- The switch surface is gone: `GET`/`PATCH /api/v1/tenants/{tenant}/settings/data-scope`,
  the `GET /api/v1/organization/settings/data-scope/impact` pre-flight report,
  the web console's "see everything" banner and the Settings → Teams card.
  Settings → Teams states the rule instead.
- The column itself is retired in steps:
  1. no code reads it for visibility;
  2. migration `000910` (expand) stores `nothing` in every organization, keeps
     the `nothing` default and replaces the CHECK with
     `members_without_group_see = 'nothing'`, so `everything` can never be
     stored again; its down migration restores the `000247` CHECK and does
     **not** flip any organization back;
  3. migration `001483` (contract) drops the column and its CHECK.

**One enforcement point.** `internal/app/datascope.Enforcer` resolves the
caller's scope (caller and admin flag come from the HTTP auth context, wired in
`internal/server/services.go`) and is shared by every service. Nil-safe: an unwired
service is unrestricted. Out-of-scope by-id access returns **404**, never 403 —
the same answer as a missing row, so it is not an existence oracle; in bulk
results an out-of-scope id is reported exactly like an unknown id.

- **By-id routes:** `middleware.DataScopeGuard` runs last on every token-tenant
  chain (`buildTokenTenantMiddlewares`). Any request under
  `/api/v1/assets/{uuid}/**`, `/api/v1/findings/{uuid}/**`,
  `/api/v1/compliance/findings/{uuid}/**` or
  `/api/v1/verification-checklists/{uuid}` — read or write, the object or any
  sub-resource, including routes added later — is checked before the handler.
- **Request memo:** the guard also installs a memo in the request context
  (`datascope.WithRequestMemo`), so the checks a service repeats after the
  guard (resolve the caller's scope, assert the finding or asset, asset in
  scope) cost their queries once per request. It belongs to that request only,
  every key carries the tenant and the whole caller (user, admin, owner, API
  key), only resolved scopes and "allowed" answers are kept (a refusal or a
  lookup error is asked again), and a context that outlives its request stops
  using it after 10 seconds. There is no cross-request cache: a revoked group,
  role or grant is seen by the next request.
- **Bulk-by-id and id-in-body paths:** services filter with the same enforcer.
- **Grouped / by-filter finding queries** (`/findings/groups`, related CVEs,
  verify / reject-fix / fix-applied by filter, assign-to-owners):
  `FindingActionsService.visibleTo`
  applies the enforcer's scope and the findings list's pentest-membership rule;
  the group builder (`buildFilterWhere`) honors both filter fields with the
  list's meaning, and a rule without a tenant matches nothing. Remediation
  groups resolve the scope in `remediation.GroupService` and pass it to the
  key repository (`ListGroups`, `OpenFindingIDs`). Do not set
  `FindingFilter.DataScopeUserID` by hand in new code: use the enforcer
  (`Resolve` + `WithDataScope`), which knows who is an administrator or holds
  full data access. Inside the finding package every filter-driven path
  goes through one helper (`visibleFilter`: `visibleTo`, `ListFindingIDs`).
  Three older paths still set the field themselves with the caller's admin
  and full-data decision — the findings list/search, the asset list and
  `/findings/stats`; their SQL gives the same answer as a resolved scope (no
  scope row, nothing).
- **Attack simulation targets** follow the scan act-scope rule at create,
  update and run (`SimulationService.refuseTargetsOutOfActScope`: asset ids via
  `FilterAssetRefs` + `actscope.Check`; 404 otherwise; 21b H4). Simulation
  list/get are not scoped yet (RFC-050 W3 remainder).

- **Scheduled scans act as their owner, never as the system** (21b H2/H3):
  clone and import set `created_by` to the actor (act scope checked on the
  direct targets); a scheduled run refuses a scan with no owner and pauses a
  scan whose owner is no longer an active member (`scan.refuseOwnerlessSchedule`).

- **Asset findings list** (`GET /assets/{id}/findings`) goes through the
  same `visibleFilter` as the findings list: scope plus the pentest-membership
  rule, so a pentest finding (PoC in its metadata) reaches campaign members
  only (21b H5).

- **Asset-less exposures are full-data only for writes too** (D11, research
  21b H1): exposure create, ingest and bulk ingest refuse an exposure with no
  `asset_id` from a restricted caller (400), so the fingerprint upsert cannot
  overwrite an asset-less exposure a restricted member cannot see.
- **Group-modification cap** (RFC-050 W7, 21b M-4): unassign, ownership
  update and removing another member from an access group need the caller to
  hold every asset the group holds (`GroupService.requireWholeGroupInScope`,
  the same check as adding members under D13); unrestricted callers are not
  capped and leaving a group oneself is always allowed.
- **Indirect lists:** the resolved scope is pushed into SQL as
  `asset_id IN (SELECT asset_id FROM user_accessible_assets WHERE user_id = $u AND tenant_id = $t)`
  (index `(user_id, asset_id)`), built once in `postgres.dataScopeCond`.
  A read of all links of a component looks each asset up instead
  (`filterspec.ScopeProbeSQL`), the same rule in a form that stays fast on a
  database without statistics; a test compares the two.
- **Only an active principal has scope** (member lifecycle, RFC-050,
  migration 001044). `user_accessible_assets` holds rows only for an ACTIVE
  membership of an ACTIVE account: every refresh function is gated by
  `principal_is_active(tenant, user)`, a disable drops the rows in its
  transaction and a re-enable recomputes them (`refresh_access_for_user`)
  from the frozen groups and grants. `HasFullDataRole` is false for an
  inactive member, and `datascope.MembershipAdminLookup` answers
  `ErrInactivePrincipal` for a disabled or offboarded member, so a background
  job acting for them (scheduled scan, report) refuses instead of running
  with a bypass the person no longer holds.
- **The scope follows its sources in the same transaction** (migration
  001051, RFC-050 W6). Database triggers keep `user_accessible_assets` in
  step whatever code path writes: a group asset row inserted or deleted
  (`asset_owners_scope_sync`), a member leaving a group
  (`group_members_scope_sync`), a group deactivated or re-activated
  (`groups_active_scope_sync`, recomputes every member), a group deleted (its
  asset rows go first, `groups_delete_scope_sync`), a scope rule deleted or
  deactivated (its auto-assigned rows go, instead of `ON DELETE SET NULL`
  orphaning them). A user keeps an asset another active group or a direct
  grant still gives. Narrowing a rule reconciles the whole group (stale
  auto-assignments removed), and an asset-group change reconciles the rules
  of that tenant (it used to look them up with a zero tenant id). Before,
  deactivating a group never removed the access it granted (21b H6/L-12).

### Member lifecycle (disable, offboard, erase)

A person is never hard-deleted (RFC-050 §2). Every membership gate is a
positive check (`Membership.IsActive()`), never `!IsSuspended()`, and
`users.status` must be `active` on every authenticated request.

| Action | Access | Held sources | Owned work |
|---|---|---|---|
| Disable (`/suspend`, SCIM `active=false`) | cut at once in this organization: tenant tokens refused per request and at exchange, sockets closed, keys `suspended`, scope rows dropped; sessions as below | frozen (groups, grants, ownership kept) | scan schedules `paused`, report schedules and workflows deactivated, administrators notified |
| Re-enable (`/reactivate`) | restored: keys re-activated, scope recomputed | unchanged | stays paused until an administrator resumes it |
| Offboard (`/offboard`, `DELETE`, SCIM delete) | gone: keys `revoked`; sessions as below | stripped: groups, grants, engagement memberships, roles, invitations; membership kept as an `offboarded` tombstone | reassigned (mandatory) to another active member of the tenant; open findings may go back to the queue |
| Erase (`/erase`, owner) | — | — | — ; name and email anonymised, rows and foreign keys kept |

**Sessions on disable and offboard.** Accounts are global, so one session
serves every organization of the person. Cutting a member in one
organization ends only that organization's access:

- the organization's own data is closed at once without touching sessions:
  every tenant route and the WebSocket upgrade re-check the membership
  (`RequireMembership`, `RequireActiveMembershipFromJWT`), the membership and
  permission caches are dropped, and token exchange and refresh mint tokens
  only for active memberships;
- the sessions that this organization's IdP signed in end (`sessions.idp_tenant_id`):
  the organization's assertion was their only proof of identity;
- every other session stays (password, social login, another organization's
  IdP), so an administrator of one organization cannot sign a member of
  another out;
- a person with no other organization left loses every session.

Account-wide actions still end every session: erasing personal data, a
password reset or change, and a platform administrator disabling the account.

SCIM delete offboards when the member owns nothing to reassign; otherwise it
disables and asks administrators to finish. A re-invite, admin add, SCIM
provisioning or SSO JIT re-activates a tombstone from zero (only the new
role). Tombstones yield no token, no tenant-switcher entry, are left out of
the default member list (`?status=offboarded|all` shows them) and out of SCIM.

### External members (RFC-058, amended by RFC-095)

A member whose email domain the organization does not hold is **external**.
The domain may belong to another organization (their home organization), be
a personal address, or be a work domain nobody has verified.

- **Who may be invited** is the organization's policy, `Security.invitees`:
  `any` (default), `verified_domains`, or `allow_list` (verified domains plus
  `allowed_domains`). An organization with `allowed_domains` from before reads
  as `allow_list`. Refusals carry the codes `INVITEE_NOT_ON_VERIFIED_DOMAIN`
  (403) and `INVITEE_DOMAIN_NOT_ALLOWED` (400).
- They join only by accepting an invitation addressed to them. Adding an
  existing account or creating an account for them is refused
  (`ErrExternalNeedsInvitation`).
- They may be invited to, or given, **any role but owner**. They never hold
  the owner role (DB CHECK and triggers on `tenant_members` and `user_roles`).
  A role "above member" (the admin role, full data access, or a privileged
  permission the built-in member role does not carry: members, teams, roles,
  API keys, settings; `permission.IsAboveMember`):
  - needs the inviter's or assigner's **step-up** (`CreateInvitation`,
    `RoleService.capExternalTarget` on every assignment path,
    `UpdateMemberRole`); a grant carried out for someone else, such as an
    invitation being accepted, is not asked again;
  - makes every token mint for that member require a **second factor**
    (`AuthService.enforceOutsidePrivilegePolicy`), including the token the
    refresh-token acceptance mints;
  - is refused when an active trust with their home organization caps them
    (`max_role` viewer or member, `ErrExternalRoleCeiling`);
  - never comes through a team: full data access reaches an outside person
    only through a role given to them directly (`ErrExternalTeamFullData`).
- **End of access** is optional for everyone. With
  `Security.external_access_end_required` on, an outside person no
  organization manages must have one:
  - 90 days by default, 365 at most;
  - `MemberAccessExpiryController` suspends the membership within a minute
    (`suspended_reason = expired`), in that organization only;
  - `PATCH /api/v1/organization/members/{member_id}/access` (owner/admin,
    `members:write`) sets a new end date and re-enables them; a change that
    widens access (a later end, no end, or re-enabling) needs a recent sign-in
    (step-up), shortening does not;
  - a plain reactivation is refused.
- **API keys** follow the member: allowed unless an active trust with their
  home forbids keys, and never beyond the end of access.
- **Acceptance re-authorizes the invitation** as the inviter: an inviter who
  left, was suspended, or no longer holds the owner or admin role (or, for the
  admin role, is no longer the owner), or can no longer grant one of the
  roles, voids the invitation (`INVITATION_NO_LONGER_VALID`, 403) and nothing
  is granted. Both acceptance paths (`/invitations/accept` and
  `/invitations/accept-with-refresh`) run the same `TenantService.AcceptInvitation`.
- The host sees the home organization's name only.
- **Trusted organizations** (`/api/v1/organization/trusts`):
  - reading needs owner/admin plus `members:read`; every change needs an owner with step-up;
  - the service checks the caller's side: the host asks and changes settings, the home accepts, either ends;
  - a third organization gets 404;
  - a request answers the same for every domain and the host sees the home's name only after it accepts; 10 requests a day per host (`docs/architecture/trusted-organizations.md`).
- **Home-realm sign-in:** an active trust lets a home organization's identity provider sign its people in to the host, within the trust's role ceiling (viewer or member). This is never weaker than the host's SSO and 2FA policy.
- **Ending a trust** suspends the host's external members homed there.

### Coverage

| Surface | Before (audit 2026-10, F4) | Now |
|---|---|---|
| `GET /assets`, `/findings` (list, search), `/findings/stats` | scoped | scoped (unchanged) |
| `GET /findings/groups` (every `group_by`: asset, CVE, rule, owner, component, severity, source, type; incl. the total-groups count and the `statuses=fix_applied` Pending Review queue) | **bypass (group names + counts tenant-wide; listed as scoped by mistake)** | scoped: groups and their counts come only from in-scope findings; pentest findings only to campaign members (the view lists no pentest findings at all) |
| `GET /findings/related-cves/{cve}` | **bypass (CVE ids/titles/counts)** | scoped (both the source CVE's components and the related findings) |
| `GET /assets/{id}`, `/findings/{id}`, `/findings/{id}/activities`, `POST /findings/{id}/comments` | scoped | scoped (guard + service) |
| `GET /assets/{id}/full`, `/assets/{id}/findings`, `/assets/{id}/{owners,relationships,components,services,identifiers,state-history,sla-policy}` | **bypass** | 404 (guard) |
| `GET /findings/{id}/{comments,priority-explanation,dataflows,approvals,evidence,ai-triage}` | **bypass** | 404 (guard) |
| `GET /findings/{id}/source-records` (`findings:read`) | new | 404 (guard + `GetFindingWithScope`); the finding's per-source records, every join pinned to the tenant; the sensor only with `sensors:read`; text redacted for secrets on read |
| `GET /findings/{id}/identity` (`findings:read`) | new | 404 (guard + `GetFindingWithScope`); merged duplicates and their tools listed only when in the caller's scope, no count of the others; names only, never a key or value |
| `PATCH /findings/{id}/{status,severity,triage,classify,remediation}`, `PUT /tags`, `POST /{assign,unassign,verify,...}`, `DELETE /findings/{id}` | **bypass (write)** | 404 (guard) + service check (`getFindingWithTenantCheck`, status, delete) |
| `POST /findings/{id}/severity-requests/{request_id}/{approve,reject}` (`findings:approve`), `/cancel` (`findings:severity`, requester only) | new | 404 (guard) + `getFindingWithTenantCheck`; the request must belong to that finding and tenant; approve runs the approval policy (never the requester or an asset owner, approver needs the finding in scope) |
| `PUT/DELETE /findings/{id}/comments/{comment_id}` | bypass | 404 (guard) + comment's finding checked |
| `POST /comments/{comment_id}/reactions`, `DELETE /comments/{comment_id}/reactions/{emoji}` | (new) | comment resolved by (tenant, id); its finding goes through the comment-list gate (data scope, or pentest campaign membership instead of it; a client reaches client-visible comments only): 404. Removing another member's reaction (`?user_id=`) needs owner/admin and is audited |
| `PUT/DELETE /assets/{id}`, activate/deactivate/archive, crown-jewel, snooze, sync, scan | **bypass (write)** | 404 (guard) |
| `POST /findings/bulk/status`, `/bulk/assign` | **bypass (write)** | out-of-scope ids skipped, reported as not found |
| `POST /findings/actions/verify`, `/reject-fix` (by ids), `/fix-applied` (filter) | partly | scoped |
| `POST /findings/actions/verify`, `/reject-fix` (by `filter`, Pending Review) | **bypass (write: the scope field was set but the filter builder ignored it)** | scoped; admins unchanged |
| `GET /findings/remediation-groups`, MCP `list_remediation_groups` | **bypass (fix titles, keys, counts tenant-wide)** | groups and counts from in-scope findings only |
| `POST /findings/remediation-groups/{key}/resolve` | partly (out-of-scope members not changed, but counted against the abuse guard and reported as `failed`) | only in-scope findings are counted, changed and reported |
| `POST /findings/actions/assign-to-owners` | **bypass (write)**: fail-open for members without a group even under policy `nothing`; pentest findings of other campaigns assigned; admins with a scope row restricted | enforcer scope + pentest rule; admins unrestricted |
| `GET /findings/stats` under policy `nothing` when the scope lookup fails | fell through to tenant-wide counts | error (fail closed) |
| `POST /findings/bulk/status` on a pentest finding | **bypass (write)**: changed it, for any holder of `findings:bulk_update` whose scope covers the asset, campaign member or not (the single-finding path refuses) | refused like the single-finding path (`failed`, "managed via the pentest module"); other ids in the call unaffected |
| `POST /remediation/campaigns/{id}/resolve` (filter campaign) | ids counted tenant-wide against the abuse guard and its 2000 cap, then out-of-scope ones skipped by the bulk path; a campaign filtered to pentest findings changed them | ids taken from the caller's scope and pentest rule (`ListFindingIDs`), pentest findings refused by the bulk path; the keyed (solution-family) path goes through the remediation-group resolve above |
| `POST /remediation/campaigns/{id}/resolve` (gate and filter) | `findings:remediation:write` alone could mark findings fixed; an unparseable condition was dropped and a status-only filter counted as scope, widening a resolve to the organization | `RequireAll(findings:remediation:write, findings:fix_apply)`; the filter is parsed strictly (400 on save, 400 on resolve of an old unparseable one), a status alone is not scope, only `active`/`validating` campaigns resolve |
| `/remediation/suggestions*` (new, RFC-098) | — | listed and read through in-scope findings only (no ids or owner partitions of the others; `hidden_members` counts them; none visible = 404); a decision or accept needs every finding in scope (a join also every finding of the target task); `POST /{id}/approve` is gated on `findings:remediation:read`: without `findings:remediation:write` only an as-is join or task route to the caller (or their group) on assets they own (primary/secondary) is accepted, 403 otherwise |
| `GET /remediation/actions/{id}` (RFC-098) | — | a restricted member reads an action only when they can see one of its tasks; otherwise 404 |
| `PATCH /remediation/actions/{id}` (auto-join, RFC-098) | — | needs a caller with no data-scope restriction (the rule acts on findings beyond any scope) |
| `/remediation/moves*`, `/remediation/tasks/{id}/splits|merges` (RFC-098) | — | every task involved must have all its findings in the caller's scope, and every named finding too (404 otherwise); another tenant's task is 404 |
| `POST /remediation/tasks/{id}/resolve` (RFC-098) | — | `RequireAll(findings:remediation:write, findings:fix_apply)`; every finding of the task in the caller's scope; each finding moves only through the bulk path's legal steps and owner check |
| `/remediation/tasks*` (new, RFC-098) | — | a task is listed and read through its in-scope findings only (counters, deadline and risk over those; `hidden_members` counts the rest; none visible = 404); a change needs every finding in scope; named findings must be in scope (404 otherwise) |
| `POST /assets/bulk/status`, `/assets/bulk/sync`, `/assets/bulk/tags`, `/assets/bulk/keep-hidden` | bypass | out-of-scope ids skipped (counted as failed) |
| `POST /assets/bulk/reactivate` | new | a deleted asset has no scope rows: a restricted member restores only what they deleted themselves; any other id is `not_found` |
| `POST /approvals/{id}/{approve,reject,cancel}`; `GET /approvals` | bypass | 404 / list, total and status counts filtered in SQL |
| `GET /findings/ai-triage/requests` | n/a | only the caller's own questions, and of these only findings in scope and in campaigns open to them, decided in the query for rows and counts |
| `POST /findings/ai-triage/bulk`; `GET /findings/{id}/ai-triage/{triageId}` | bypass | out-of-scope ids reported as not found; a result is checked against its own finding |
| `GET /exploration/leads`, `/{id}`, open, approve, reject | new | a lead is seen and changed only when its subject asset is in scope (list filtered in SQL; by id 404; per-lead `not_found` in bulk results) |
| `GET /exposures`, `/exposures/{id}`, `/{id}/history`, state changes, delete | **bypass** | list filtered; by-id 404. An exposure with no asset is hidden from restricted members |
| `GET /asset-groups/{id}/assets`, `/{id}/findings` | **bypass** | filtered; 404 on a group not visible to the caller |
| `GET /asset-groups` (+ `/{id}`, `/stats`, and the group returned by create, update, add and remove) counts | **bypass (asset_count, per-kind counts, risk_score and finding_count over every member, tenant-wide; the risk and has_findings filters and the count/risk sorts could probe them; L-18)** | computed over the members in the reader's scope; filters and sorts use those values |
| `GET /asset-groups` (+ `/{id}`, search, `/stats` with its totals and breakdowns), `GET /business-units` (+ `/{id}`, search), `GET /business-services` (+ `/{id}`, `/{id}/assets`) | **bypass (every group, unit and service of the tenant with its name, description and owner, incl. the owner email; tenant-wide totals)** | only the containers visible to the caller ("Visibility of groups, units and services"); totals over those; 404 by id; owner email for full-data readers only (research/233 F1–F3) |
| `GET /attack-surface/attack-paths` | **bypass (summary counts over the whole graph)** | `top_assets` filtered and `summary` recomputed over the assets the caller may see (entry points, reachable assets, critical reachable, crown jewels at risk, total paths, max depth); reachability itself is still the whole graph's. A viewer with `dashboards:org:view` keeps the organization summary and still gets only their own rows |
| `GET /threat-intel/stats` (EPSS and KEV counts) | **bypass (organization-wide exposure counts)** | the open findings counted (EPSS high / critical, KEV past due) are those on assets in the caller's scope; `dashboards:org:view` or full data access counts the organization. The catalog totals (entries, ransomware, recently added) are public feed context. Every `/threat-intel/*` route but `/freshness` runs on the organization chain (active membership, live permissions, Threat Intel module gate), so a removed or suspended member is refused at once |
| `GET /validation/coverage` | **bypass (organization-wide KPI)** | per-severity totals, validated, downgrade and priority-class coverage count the findings on assets in the caller's scope; `dashboards:org:view` or full data access counts the organization |
| `GET /scans/coverage` | **bypass (organization-wide estate)** | the scannable estate counted (total, never scanned, covered, stale, critical uncovered, oldest dispatch) is the caller's in-scope assets; `dashboards:org:view` or full data access counts the organization |
| `GET /ctem-cycles/metrics/trend` | **bypass (organization-wide cycle metrics)** | the series and maturity are computed per organization, so a restricted member without `dashboards:org:view` or full data access gets 403 |
| `GET /attack-surface/exposure-chains`, MCP `get_exposure_chains` | **bypass** | a chain is returned only when every hop is in scope |
| `GET /attack-surface/stats` | bypass | asset counts, exposed-services list and recent changes scoped |
| `GET /dashboard/stats` recent activity | **bypass (finding titles)** | filtered |
| `GET /dashboard/executive-summary` (+ export) `top_risks` | bypass | filtered |
| `GET /dashboard/executive-summary` (+ export) totals, `/dashboard/velocity`, `/dashboard/data-quality`, `/dashboard/process-metrics` | **bypass (organization-wide totals)** | count the viewer's own scope (same rule as `/dashboard/stats`: `dashboards:org:view` or full data access for the organization); the executive score change and the data-quality deduplication rate are not reported for a restricted viewer |
| `GET /dashboard/risk-trend`, `GET /dashboard/program-metrics` | **bypass (organization-wide history and KPIs)** | kept for the whole organization: a restricted viewer without `dashboards:org:view` gets an empty trend and a 403 on the program metrics |
| `GET/PUT/POST/DELETE /suppressions...` | **bypass (rule patterns of any asset; an organization-wide rule could be approved by a restricted approver)** | an asset-bound rule needs its asset in the caller's scope to be read, edited, approved or deleted (404 otherwise) and is left out of the list; an organization-wide rule needs full data access to create, edit, approve or delete |
| MCP `get_finding`, `explain_priority`, `list_finding_transitions`, `add_finding_comment` (by-id read, `GetFindingWithScope`) | **bypass (private program findings of a full-data role)** | the same decision as the route guard (`datascope.Enforcer`): a full-data role does not read a private bug-bounty program's findings it is not a member of; scope rows apply to everyone else |
| `GET /vulnerabilities/{id}/affected-assets`, `/cve/{cve}/affected-assets` | bypass | filtered |
| In-app notifications (`GET /notifications`, unread count, live push) for finding / asset events | **bypass (audience all, body = finding message)** | a finding/asset notice is listed, counted and pushed only to users whose scope covers its asset |
| WebSocket `finding:{id}`, `triage:{id}` | **bypass** (permission only) | also requires the finding to be in scope |
| `GET /notification-outbox` (+ `/stats`, `/{id}`, retry, delete), `GET /integrations/{id}/notification-events` | **bypass (every finding/asset event, owner emails) to members and viewers via `notifications:read` / `integrations:read`** | channel managers only: `integrations:manage` in addition (owner/admin by default); not scoped, because a channel manager already routes the whole stream (L-03) |
| `POST /assets/import/nessus-findings` | **bypass (write)**: ran as a trusted server-side sensor, so a member added findings to any host and auto-resolved any tool's findings on it (`?tool=`) | runs with the uploader's rights (`ingest.Options.Actor`): a restricted uploader only adds findings to existing in-scope assets, creates no asset, never auto-resolves; hidden and unknown hosts both count as `assets_skipped_out_of_scope`. An unrestricted uploader auto-resolves only with the default `tenable` tool (any other `?tool=` = partial coverage). Audited `asset.imported` (L-05) |
| `POST /findings/imports` | new | runs with the uploader's rights (it replaced `POST /assets/import/nessus` and `/nessus-findings`, removed): ingest `Actor` (in-scope assets only, none created by a restricted uploader), partial coverage (closes nothing) unless `coverage=full` names explicit assets visible to the uploader and they hold `findings:status` and `findings:bulk_update` with step-up (then the uncovered findings of each file's tool on them close, with the covered-scan guards); VEX documents touch only in-scope findings and close only under `INGEST_VEX=enforce` with `findings:approve`. Rate limited per organization; audited `asset.imported` ([finding-import.md](finding-import.md)) |
| `GET /findings/imports`, `GET /findings/imports/{id}`, `GET /findings/imports/{id}/actions` | new | `findings:read`. Receipt counts are organization-wide: a caller with the organization view (unrestricted data scope, or `dashboards:org:view`) reads every receipt; any other caller reads only the uploads they made, and any other receipt is 404. `by_severity` and the action rows are limited to findings in the caller's data scope and the pentest visibility rule ([ingest-receipts.md](ingest-receipts.md)) |
| `GET /findings/{id}/imports` | new | `findings:read`; the finding must be in the caller's data scope (404 otherwise); lists receipt ids, kinds, tools and actions, never counts |
| `GET/POST/PATCH/DELETE /import-mappings...` | new | organization configuration (RFC-126): reads need `integrations:read` or `assets:import`, writes, verify and preview `integrations:manage` (delete with step-up); preview maps an uploaded sample and reads no stored finding or asset; a mapping of another organization is 404 by id or name, and `format=mapping:` on `POST /findings/imports` or a CI upload resolves only in the caller's organization ([import-mappings.md](import-mappings.md)) |
| `GET /components/{id}/assets` (reverse lookup), `GET /components` (incl. `?asset_id=`, export), `POST/PUT/DELETE /components[/{id}]`, `POST /components/import?asset_id=`, `GET /vulnerabilities/...` dependency detail | **bypass**: names, criticality and risk of every asset using a package; writes on any asset of the tenant | the reverse lookup and list only show in-scope assets (`dataScopeCond` in SQL); an out-of-scope asset id or dependency id answers 404 (`ComponentService`, `SBOMImportService`; L-10) |
| `/repositories/{id}/branches/**` (list, get, default, compare, create, update, delete) | **bypass** (tenant only) | the repository must be in scope (`AssetService.GetAssetInCallerScope`): 404 otherwise (L-10) |
| `GET /threat-models` (+ `/{id}`, `/{id}/coverage`), `POST /threat-models/generate` | **bypass** (crown-jewel model names, threat paths through any asset) | crown-jewel models of out-of-scope assets are hidden (404 by id, also on generate, which names the asset); a threat is listed and counted in coverage only when its entry point, target, hop and evidence finding are all in scope. A restricted member's model counters (`threats_total`, `threats_open`, `threats_mitigated`, `threats_covered`, `coverage_pct`, in the list, the model and generate) are counted over the threats in scope; an unrestricted caller gets the stored organization totals |
| `POST /asset-groups`, `PUT/DELETE /asset-groups/{id}`, `DELETE /asset-groups/bulk` with a business unit | group permission only (the unit changes the effective criticality of the group's assets) | setting, changing or clearing the unit, and deleting a group that has one, also need `ctem:priority_rules:write` (403, nothing stored); an unchanged unit is no change, and a unit the caller cannot see gives the answer of an unknown name |
| `GET/POST/DELETE /business-services/{id}/assets`, `POST/DELETE /business-units/{id}/assets` | **bypass** (names; links change an asset's effective criticality) | the list shows in-scope (and not deleted) assets; linking or unlinking an out-of-scope asset answers 404 (L-10) |
| `GET /ctem-cycles/{id}/scope` | bypass (asset names of the snapshot) | in-scope assets of the snapshot only (L-10) |
| `/credentials/**` (list, identities, identity exposures, related, stats, get, reveal, resolve, accept, false-positive, reactivate) | **bypass**: every leak of the tenant, incl. reveal and state changes, while `/exposures/{id}` hid the same row | leaks on in-scope assets only (`dataScopeCond`); an asset-less leak is in nobody's asset scope (unrestricted callers only); by id: 404. Stats count only those (and only credentials) (L-10) |
| MCP `list_active_cves` (was also `GET /vulnerabilities/active`, `/active/stats`, now removed) | bypass (CVE ids, affected counts) | the vulnerabilities list read: the findings list's compiled filter as the key's owner (L-10) |
| `GET /groups/{g}/assets` (`groups:read`, a member default) | **bypass** (any team's asset names) | only the group's assets in the caller's scope are listed and counted (L-10) |

### Dashboards follow the viewer

Owner decision D6 (research doc 15 P1-4): a dashboard number means "in what
you can see". `GET /dashboard/stats` counts (assets and findings by type,
status, severity, averages, repositories, the monthly finding trend) are
computed with the same SQL condition as every scoped list:

| Viewer | Counts |
|---|---|
| Owner / admin / full-data role / unrestricted member | the organization |
| Restricted member | only their in-scope assets and those assets' findings (0 in a fail-closed organization without a group) |
| Restricted member with **`dashboards:org:view`** (was `dashboard:aggregate`, renamed by migration `dashboard_ownership`; owner and admin by default, custom roles when granted; full-data grade, see [dashboards](dashboards.md)) | the organization totals on these legacy endpoints; an asset type or sub-type under 5 is counted in "other", with the next smallest while "other" is still under 5, so a total does not single out an asset they cannot see; counts by severity and status are shown as they are. Organization dashboards show a restricted viewer the organization totals with [names and small named groups limited](../specs/dashboard-names-by-viewer.md) |

Recent activity and top risks are row data and stay limited to the viewer's
own scope whatever the permission: an aggregate viewer's top risks are queried
with their own row scope, not cut down from the organization's top five (the
totals keep the organization scope and the folding of small groups).

Pentest findings follow the findings list on every dashboard query: for
anyone who is not an organization administrator, a pentest finding is counted
or shown only to a member of its campaign, and never as a draft or in-review
finding for the campaign's `client` role. The dashboard SQL ANDs the same
predicate the findings list compiles (`vulnerability.FindingMemberVisibilitySQL`,
one rule for both), with the user taken from the authenticated principal.
Recent activity, the monthly trend, velocity and the executive new-finding
count also leave out unpublished pentest findings (draft, in review) for
everyone, administrators included. The same rule covers the other figures
the dashboard shows beside these: the threat-intel exposure counts (EPSS and
KEV, `GET /threat-intel/stats`), the validation coverage and downgrade figures
(`GET /validation/coverage`) and the program metrics (`GET
/dashboard/program-metrics`), where a pentest draft or in-review finding
counts for nobody. Program metrics and the risk trend are kept for the
organization, so a restricted viewer needs `dashboards:org:view` (or full data
access) for them; the risk trend is a daily organization snapshot and cannot
follow the pentest rule per viewer. A CTEM cycle's `charter_evaluation` is
computed from the organization's metrics: `GET /ctem-cycles` and
`/ctem-cycles/{id}` (and the close and scope-refinement responses) leave that
one field out for a viewer who would be refused the cycle metrics, and the rest
of the cycle stays readable. Every dashboard figure computed for the caller
reads the data-scope enforcer's `ViewerScope` (one decision for the
`dashboards:org:view` check) and refuses when the enforcer is not wired; the
attack-path and exposure-chain reads for a caller refuse likewise
(`datascope.ErrNotConfigured`) instead of returning the organization's result.
MTTR (`GET /dashboard/mttr` and
`/dashboard/mttr-analytics`) follows the viewer the same way (research 24
§5.1): a restricted member averages their own in-scope findings, with
`dashboards:org:view` the organization. The other dashboard metrics
(velocity, data quality, risk trend, program, process and executive metrics)
move the same way in a follow-up; until then they stay in the table below.

Remediation campaigns hold tasks, never findings (remediation-campaigns.md):
a restricted member sees a campaign they created or own, or one with a task
holding a finding in their scope; its summary counts only those tasks and
findings (`hidden_tasks` counts the rest). They change a campaign only when no
task of it has a finding outside their scope, add only tasks they may change,
and move a task out of another campaign only when they may change that one.
Completion and the reconcile read the organization-wide summary; a read never
stores anything.

### Scheduled report recipients

A scheduled report mails organization posture out, so its recipients are
limited (owner decision D12, research doc 15 L-19): an **active member of the
organization**, or an address in one of its **`Security.AllowedDomains`**
(exact domain, case-insensitive; no allowed domains means members only).

- `POST /reports/schedules` refuses (400) any other recipient; activating a
  schedule (`PATCH /reports/schedules/{id}/toggle`) re-checks, so a schedule
  written before the rule, or whose recipient has left, is not switched back
  on with them.
- The scheduler re-checks every recipient at send time and skips the ones no
  longer allowed (logged); with nobody left it sends nothing (`no_recipients`).
- Create, activate, pause and delete are audited (`report_schedule.*`, with
  the recipients, and the creator when someone else changes it).

### Report schedule ownership

`reports:write` creates a schedule; only its **creator** or a holder of
**`reports:manage`** (owner and admin by default) may pause, resume
(`PATCH /reports/schedules/{id}/toggle`) or delete it. Anyone else gets 403;
another organization's schedule is 404. A schedule without a recorded creator
is managed only through `reports:manage`.

Recipient addresses are personal data: `GET /reports/schedules` and
`GET /reports/schedules/{id}` return `recipients` only to the creator and
`reports:manage` holders, and an empty list with `recipient_count` to every
other `reports:read` holder. Each row carries `created_by`, `created_by_name`
(a display name, never an email) and `can_manage`, which the web uses to show
or hide the toggle and delete actions.
- The report body is still tenant-wide; rendering under the creator's scope is
  part of P1-4 (D6).
### Scheduled reports render under their creator's scope

**Work done as a stored person.** A schedule, a digest, a rule or a queued upload runs without a session, in the
name of the person stored on it. `datascope.Enforcer.AssertMayAct` is the one rule for all of them: an active member
with an active account, before the end of the membership, who holds a role, directly or through a team. `ForUser`
passes it before it resolves a scope, so no caller can leave it out. A service account may hold no role by design. When
the person may no longer act, a scheduled report is not rendered, an asset group rule and a scheduled scan are paused,
and a queued upload is refused.

Owner decision D6 (research doc 15 P1-4): a scheduled report shows what its
creator can see, decided at each run (`datascope.Enforcer.ForUser`, the same
admin and full-data rules as a request). A restricted creator's report
counts only their in-scope assets and findings (none without a scope row; the
trend window takes the same scope). A schedule with no recorded creator, or whose creator can no
longer be resolved (left the organization), is not rendered or sent
(`failed`).

### Automations: who may edit, publish and approve (RFC-125)

| Route | Permission | Also |
|---|---|---|
| `GET /workflows`, `/workflows/catalog`, `/workflows/{id}`, `/{id}/versions[/{versionId}]`, `/{id}/trace`, `GET /workflow-runs[/{id}]` | `automations:read` | runs and trace counts follow the caller's data scope (out of scope: 404, not counted) |
| `POST /workflows`, `PUT /{id}` (name, description, tags), `PUT /{id}/graph`, nodes, edges, `POST /{id}/preview`, `POST /{id}/verify`, `POST /{id}/runs`, `POST /workflow-runs/{id}/cancel` | `automations:write` | building a step needs its own permission; preview samples only the caller's scope; a manual run acts as the caller |
| `POST /{id}/publish`, `POST /{id}/versions/{versionId}/rollback` | `automations:publish` | every step's permission; elevated risk: step-up; high risk: the version waits for a second publisher |
| `POST /{id}/versions/{versionId}/approve` | `automations:publish` | step-up, not the publisher, the reviewed digest, every step's permission |
| `PUT /{id}/mode` (simulate), `PUT /{id}` with `is_active`, `DELETE /{id}` | `automations:publish` | no step-up: pausing and switching to simulate narrow |
| `POST /workflow-runs/{id}/approve` | `automations:publish` | a run paused at its change cap continues; the run's subject must be in the caller's scope |

No automation step writes false positive, accepted, resolved or duplicate:
`update_status` sets only confirmed or in progress, and the request actions
create requests no single person may decide, whatever the organization's
approval level (`approvalpolicy.Request.AutomationMade`).

Risk classes: low (tags), elevated (status, assignment, tickets,
notifications, AI triage), high (scans, false-positive and acceptance
requests, chaining on, a change cap above the default). Migration
`automations_permissions` renamed `findings:workflows:{read,write}` one to one
and gave `automations:publish` to every role that held write, so nobody lost
a power; owners and administrators hold all three.

### Automation runs act as one person

An automation run (`/api/v1/workflows`, research doc 61 §1.6) acts as one
person, its principal, and never as the system:

- a manual run (`POST /workflows/{id}/runs`) acts as the caller. The body
  names at most one subject, `finding_id` or `asset_id`; the run's data is
  built from the stored entity. `trigger_data` and any trigger type other
  than `manual` are refused, so a caller cannot point an automation at an
  entity by forging the event that names it. The caller must hold the
  permission of every step, and the subject must be in their data scope (a
  subject outside it answers 404, like one that does not exist);
- an event run acts as the automation's owner (`automations.created_by`,
  the column the member lifecycle pauses and reassigns). Whoever creates,
  publishes or switches on an automation becomes its owner. Editing the
  draft (graph, node, edge) does not: a draft only runs in simulate, and a
  live automation runs its published version until someone publishes again
  ([automations.md](automations.md), "Versions and mode").

Before every action and notification step the principal is checked again,
live (`workflow.PrincipalAuthorizer`): an active member with an active
account, holding the step's permission (`workflow.NodePermission`: the
direct route's permission, e.g. `findings:write` for a status change,
`scans:write` to start a scan, `integrations:read` for a notification), with the run's subject and any
finding the step names in its config inside their data scope. A failed check
fails the step with `AUTOMATION_RUN_NOT_AUTHORIZED` and changes nothing. The
step then runs with the principal in its context, so the services it calls
apply the same scope. An automation with no owner runs no step.

A `trigger_scan` step starts the scan **as the principal**: the run's
`triggered_by` is the principal's user id, so the run's act scope (chained
stages, the claim-time re-check) is the principal's, never the scan owner's. The
automation that caused it stays in the run context (`automation_cause`) and
the run is recorded as an automation run (`trigger_type = automation`), so the
console still labels it "Automation". A step without a principal starts no
scan. The scan's owner (`scans.created_by`) is who acts only for the scan's
own schedule.

Editing needs the same permissions: building a node needs its permission,
and any change to what an existing automation does (an edge, deleting a
node, a node edit, switching it on) needs the permission of every step it
has. There is no free-form outbound HTTP action: the `http_request` action
is removed (migration `automations_removed_types` switched off every
automation that held one and dropped its stored headers), and outbound calls
go through a registered notification integration. A stored node of any
removed type runs nothing; a step naming an unknown type needs
`integrations:manage` (administrators) and is refused before it runs.

### Tenant-wide aggregates still to scope (counts only, no row data)

These still return aggregates over the whole tenant to every holder of the
read permission; none exposes a row, name, title or id of an out-of-scope
object. This is **debt, not a decision**: owner decision D6 (2026-10-04) is
that aggregates follow the viewer's scope, with org-wide totals only through
`dashboards:org:view` and a k ≥ 5 floor. Scoping them is RFC-050 W16;
`/dashboard/stats` already follows D6, and so do the threat intel, validation
coverage, scan coverage and attack-path summary counts (section "Data scope"
above); the cycle metrics trend needs `dashboards:org:view` or full data access.

| Endpoint | Why tenant-wide |
|---|---|
| `GET /dashboard/{velocity,data-quality,risk-trend,process-metrics,program-metrics}`, executive-summary metrics | program-level KPIs, counts and averages |
| `GET /attack-surface/stats` average risk score and per-type breakdown | aggregate; the counts and row lists on that endpoint are scoped |
| `GET /assets/stats`, `/assets/facets`, `/assets/tags` | aggregate counts / tag vocabulary |
| `GET /exposures/stats` | counts by state/severity, MTTR |

**Organization-wide on purpose:** `GET /suppressions/{id}/preview` counts the
organization's open findings a suppression rule would close. Approving the rule
closes them organization-wide, so the approver must see that number whatever
their own data scope; the route is gated by `findings:suppressions:approve`
(not the read permission) so only people who can approve see it, and it returns
a count only, never a finding (see `suppression-rules.md`).

**Not covered by data scope** (separate access models): pentest findings and
attachments (campaign membership), remediation campaigns,
scans, audit logs, report schedules, and access-control administration
(`/groups/{id}/assets/{assetId}`, which defines scope and needs `groups:write`).
The reachability oracle used by priority classification and threat models reads
the full graph on purpose (`GetExposureChains` stays unscoped).

**Asset references a caller writes** go through `datascope.Enforcer.AssertAssetRef`:
the asset must be a live asset of the tenant (checked for unrestricted callers
too) **and** in the caller's scope; a foreign, unknown, deleted or out-of-scope
id all answer 404. It fails closed when not wired (research doc 15, L-02;
research doc 21b, C1/C3/C4). Used by:

- `POST /pentest/campaigns/{id}/findings` (`asset_id`);
- `POST /findings` (`asset_id`; a `branch_id` must also be a branch of that
  asset, which pins it to the tenant);
- `POST /exposures` and `POST /exposures/ingest` (`asset_id`; the bulk ingest
  uses the batch form `FilterAssetRefs` and drops refused items with the one
  reason `asset not found`);
- `POST /scan-workflows/{id}/runs` (`asset_id`, which is copied into every step
  command; a workflow trigger with no user gets the tenant check).

**Database backstop** (migrations 000920-000922): every column that references
`assets(id)` from a table with a `tenant_id` also has a composite foreign key
`(tenant_id, <asset column>) → assets(tenant_id, id)`, so a cross-tenant
reference is refused by the database whatever code writes it, including
internal writers (ingest, EASM, CT monitor). A new table that references
assets must add one; `TestAssetRefTenantFKs_Schema` fails otherwise. Tables
without a `tenant_id` (`asset_owners`, which has its own same-tenant trigger,
`asset_repositories`, `asset_group_members`, `asset_sources`,
`compensating_control_assets`) are not covered; their
writers join the asset in the caller's tenant.

Pre-delete counts are tenant-scoped: `DELETE /assets/{id}` counts only the
tenant's own findings, so a row another tenant pointed at the asset neither
blocks the delete nor has its count disclosed.

Outside a request (WebSocket subscriptions, cross-organization dashboard) admin
status is the team role from `v_user_effective_role` (owner/admin) — the same
source as the access token's `admin` claim; the live-push recipient query reads
the same view in SQL. Keep them in step if that derivation changes.

## Module-Gate Layer (per-tenant feature gating)

Above the permission and role checks there is a third, orthogonal layer: the
**module gate**. `middleware.ModuleGate.RequireModule(moduleID)`
(`internal/infra/http/middleware/module_gate.go`) wraps a route group and returns
`403 MODULE_NOT_ENABLED` when the tenant has explicitly disabled that product
module. It is wired onto **26 route groups** in
`internal/infra/http/routes/routes.go` — e.g. `attack_surface`, `exposures`,
`suppressions`, `remediation`, `compliance`, `pentest`, `threat_intel`,
`reports`, `ctem_cycles`, `attacker_profiles`, `business_services`,
`compensating_controls`, `priority_rules`, `scope_config`, `components`,
`relationships`, `credentials`, `workflows`, `integrations`, `scan_workflows`,
`scanner_templates`, `template_sources`, `attack_simulation`, `control_testing`,
`branches`, `iocs`.

**This is a feature gate, not a security boundary, and it is deliberately
fail-open.** A nil gate, missing provider, empty tenant, a core module, or any
lookup miss all resolve to "enabled" — only an explicitly-disabled non-core
module returns 403. Disabled sets are cached per tenant with a short TTL (60s
default) and invalidated on toggle. Permission and tenant-isolation checks are
the real access-control boundary; the gate only hides modules a tenant has
turned off. Core modules (see `module.IsCoreModule`) can never be gated off.

## Middleware Reference

### Permission Middleware

```go
// Single permission required
middleware.Require(permission.AssetsRead)

// Any of the permissions (OR)
middleware.RequireAny(permission.AssetsRead, permission.FindingsRead)

// All permissions required (AND)
middleware.RequireAll(permission.AssetsWrite, permission.FindingsWrite)
```

### Role Middleware (Team Context)

```go
// Specific roles required (from database membership)
middleware.RequireTeamRole(tenant.RoleOwner, tenant.RoleAdmin)

// Minimum role level (uses hierarchy)
middleware.RequireMinTeamRole(tenant.RoleAdmin)  // admin or owner

// Shortcuts
middleware.RequireTeamAdmin()   // owner or admin
middleware.RequireTeamOwner()   // owner only
middleware.RequireTeamWrite()   // owner, admin, or member
```

### Tenant Middleware

```go
// JWT-based tenant (from token claims)
middleware.RequireTenant()

// URL-based tenant (from path parameter)
middleware.TenantContext(tenantRepo)
middleware.RequireMembership(tenantRepo)
```

## Implementation Pattern

### Permission-based Routes (Recommended)

```go
router.Group("/api/v1/assets", func(r Router) {
    // Read operations
    r.GET("/", h.List, middleware.Require(permission.AssetsRead))
    r.GET("/{id}", h.Get, middleware.Require(permission.AssetsRead))

    // Write operations
    r.POST("/", h.Create, middleware.Require(permission.AssetsWrite))
    r.PUT("/{id}", h.Update, middleware.Require(permission.AssetsWrite))

    // Delete operations
    r.DELETE("/{id}", h.Delete, middleware.Require(permission.AssetsDelete))
}, authMiddleware, userSyncMiddleware, middleware.RequireTenant())
```

### Role-based Routes (Team Management)

```go
router.Group("/api/v1/tenants/{tenant}", func(r Router) {
    // Read operations - any member
    r.GET("/members", h.ListMembers)

    // Admin operations
    r.PATCH("/", h.Update, middleware.RequireTeamAdmin())
    r.POST("/invitations", h.CreateInvitation, middleware.RequireTeamAdmin())

    // Owner-only operations
    r.DELETE("/", h.Delete, middleware.RequireTeamOwner())
}, authMiddleware, userSyncMiddleware, tenantContext, requireMembership)
```

## Role Hierarchy

```
owner (4) ─┬─ Can do everything
           │
admin (3) ─┼─ Can manage team members and settings
           │
member (2) ┼─ Can create/edit resources
           │
viewer (1) ┴─ Can only view resources
```

## Security Considerations

1. **Tenant Isolation**: Access tokens are scoped to a specific tenant. Users must exchange their refresh token for a tenant-scoped access token.

2. **Permission Validation**: The access token carries the user's full permission
   array, so the hot path checks permissions in-token with no per-request DB read.
   To close the stale-token window, a per-user **permission version** (Redis `INCR`)
   is bumped on any grant/revoke — every `RoleService` role-set change and the
   member-role update (`PATCH /tenants/{t}/members/{id}`). On every token-tenant
   request `EnrichPermissions` resolves the effective permission set from
   Redis/DB (key `user_perms:{tenant}:{user}:v{version}:{catalog}`, five minutes;
   the catalog is a digest of the permissions and built-in roles of the build, so
   a set from before an upgrade that changes them is never read), and:
   - `HasPermission` then answers **only from that fresh set**; the token's
     embedded array is never consulted again on that request, so a revoked
     permission stops working on the next request, **reads included**;
   - when the token's version is confirmed **stale**, a **write** is rejected
     with `409 permissions_stale`; a **read** proceeds only after the token's
     `admin` flag and `role` are **re-derived from the database** (the team role,
     read from `tenant_members`/`user_roles` without the membership cache), so a
     demoted admin loses the admin bypass on the next request. If the team role
     or the permission set cannot be read for a stale token, the read gets the
     same `409` (fail closed);
   - when the token is **not** stale and the permission lookup fails
     (Redis/DB outage), the token's own permissions are used: they are current,
     and an outage is not a revocation.

   Role-set changes also drop the user's cached membership, so
   `RequireTeamAdmin/Owner` see the new team role on the next request.
   `RevokeAllSessions` forces immediate re-auth. So the token is the fast path,
   but the database is the source of truth — see
   the real-time WebSocket section of this document.

3. **IDOR Prevention**: JWT-based tenant routes eliminate IDOR by design - users can only access their current tenant's data.

4. **Team Management Security**: Team operations use database-based membership verification via `RequireMembership` middleware.

5. **Owner Protection**: Team owners cannot be demoted or removed. Only team deletion removes the owner.

6. **Invitation Security**: Invitations are validated against the accepting user's email address.

7. **CSRF**: a write authenticated by a cookie needs the double-submit pair
   (`csrf_token` cookie + `X-CSRF-Token` header; `admin_csrf` for the
   console): `UnifiedAuth` and `CSRFOptional` for the session, `CheckDoubleSubmit`
   for routes that read the refresh-token cookie. A write authenticated by a
   header (Bearer JWT, `oct_` key) needs none: a page on another site cannot
   set that header. The routes that run before a session exists and set
   session cookies (`/auth/register`, `/login`, `/mfa/*`, `/token`,
   `/refresh`, `/verify-email`, `/forgot-password`, `/reset-password`,
   `/create-first-team`, `/discover`, the OAuth and SSO callbacks, and the
   console's `/admin/auth/login`, `/mfa`, `/logout`, `/idp/start`,
   `/idp/callback`) refuse a write a browser sent for another site
   (`RejectCrossSiteBrowser`: an `Origin` that is neither the request's host
   nor in `CORS_ALLOWED_ORIGINS`, `Origin: null`, or no `Origin` with
   `Sec-Fetch-Site` other than `same-origin`/`none`), so a page on another
   site cannot sign a visitor into the attacker's account (login CSRF) when
   the API is reachable from browsers directly. Calls without either header
   (the web console's server, scripts) are not affected. Browsers normally
   reach these routes through the web console, which checks the
   same-origin rule and the double-submit pair on every write itself
   (`web/docs/security-architecture.md`, section 6). The IdP's own cross-site posts (SAML ACS,
   back-channel logout) are authenticated by their signed payload instead.

## API Routes Summary

```
Public (No Auth):
├── GET  /health
├── GET  /ready
├── GET  /metrics
└── POST /api/v1/auth/*

User Profile (JWT Required):
└── /api/v1/users/me/*

JWT-Tenant Routes (Permission-based):
├── /api/v1/assets/*           → assets:read/write/delete
├── /api/v1/components/*       → components:read/write/delete
├── /api/v1/findings/*         → findings:read/write/delete
├── /api/v1/vulnerabilities/*  → vulnerabilities:read/write/delete
├── /api/v1/dashboard/*        → dashboard:read
└── /api/v1/organization/dashboards/* → dashboards:org:view (read), dashboards:org:manage (write)

URL-Tenant Routes (Role-based):
├── /api/v1/tenants                      → Any authenticated
├── /api/v1/tenants/{tenant}/members     → viewer+ (R), admin+ (W)
├── /api/v1/tenants/{tenant}/invitations → viewer+ (R), admin+ (W)
└── /api/v1/tenants/{tenant}             → admin+ (U), owner (D)

Invitations:
└── /api/v1/invitations/{lookup,decline,accept,accept-with-refresh}
                                         → token in the body; accept needs the invited email
```

Legend: (R) = Read, (W) = Write, (U) = Update, (D) = Delete

## Settled model — the rules we lock going forward

The authorization model was reviewed end-to-end (2026-09)
and standardized. The following are **decisions**, not accidents — each was made
deliberately.

1. **Allow-only, default-deny, roles only.** A user's effective permissions are
   the *union* of what their roles grant, and roles are the **only** source of
   permissions. There is no deny-override: purely additive grants keep the
   effective permission set easy to reason about and audit.

   Groups (teams) carry **data scope** (which assets their members see) and
   may be **bound to custom roles** (team role bindings, migration
   `group_role_bindings`, decisions G1-G12): every active member then holds
   those roles. A team never has a permission set of its own; the binding
   gives a role, and roles stay the only source of permissions. See
   "Team role bindings" below. Group permission sets and per-group permission overrides
   were removed: they were never read by enforcement, yet the UI said members
   inherit them. The `/api/v1/permission-sets` and
   `/api/v1/groups/{id}/permission-sets` routes are gone, no code reads or
   writes their tables, and `team:permission_sets:*` left the catalog
   (migration 000670). The tables are dropped.
   `GET /api/v1/me/permissions` now returns the caller's role-derived
   permissions (it used to return the group-derived set).

2. **Backend is the only authority.** The frontend hides controls the user lacks
   perms for as a UX nicety; it is never the boundary. Every mutation is
   independently gated server-side. UI perm checks that duplicate a server gate are
   convenience, not security.

3. **Effective permissions come from the database, not blindly from the token.**
   The token is the fast path; the per-user permission version + `EnrichPermissions`
   re-resolution + `409` on stale writes make the DB the source of truth (see
   Security Consideration #2 and the real-time WebSocket section).

4. **Granular over coarse.** Action routes are gated on the most precise permission
   that describes the action (e.g. `findings:status`, not `findings:write`), so the
   role matrix tells the truth about who can do what. Tightening a role's grant is a
   *product* decision made via seed/migration, never by silently widening a route's
   gate.

5. **Time-limited access is planned, not yet built.** Owner decision D4
   (2026-10-04, reversing the 2026-09 AUTHZ-16 "won't build") and A2: `expires_at`
   plus a reason on direct grants, group memberships and engagements, and expiry
   on role assignments and guest memberships, checked at read time
   (RFC-050 W22/W23). Built so far: external members' memberships (RFC-058)
   and **team memberships** (`group_members.expires_at`, migration 001502;
   required on `external` teams; removed within a minute of the end date,
   which recomputes the data scope). Role assignments and direct grants have
   no `expires_at` yet; revocation is immediate: disable or offboard the
   member (RFC-050 member lifecycle), or remove the grant/role
   (`RevokeAllSessions` + version bump).
5. **No time-limited grants.** There is no `expires_at` on role assignments;
   revocation is immediate via `RevokeAllSessions` + version bump. → we will **not** build expiring grants (YAGNI).

6. **The module gate is a feature flag, not a security boundary.** It is fail-open
   by design (see "Module-Gate Layer"). Never rely on it to protect data — that is
   the job of the permission gate + tenant isolation.

7. **`user_roles` is the RBAC role set; the team role comes from the system role IDs only.**
   Permissions are resolved only from `user_roles`, which holds exactly the roles
   an administrator granted (custom roles, several roles, or none).
   The **team role** (owner/admin/member/remediation_lead/remediator/viewer) is what the token's `role` claim
   and `admin` flag, `IsOwner`/`RequireOwner`/`RequireAdmin`, and
   `RequireTeamAdmin/Owner` all read. It is computed by the view
   `v_user_effective_role` (migration `000245`), one row per membership:
   - the highest of the **system roles** the user holds, matched by role
     id (`…0001` owner > `…0002` admin > `…0003` member > `…0012` Remediation lead >
     `…0011` Remediator > `…0004` viewer);
   - a user holding no system role gets the membership label
     (`tenant_members.role`, derived by `MembershipRoleForRoleIDs`), **capped at
     `member`**: an `owner`/`admin` label without the matching system role
     resolves to `viewer`. Removing every role from an administrator therefore
     removes their admin powers.
   - **Custom roles never count**, whatever their slug or `hierarchy_level`.
     Before `000245` the view took the slug of the highest-`hierarchy_level`
     role, so a custom role with slug `owner` and level 100 made its holder
     owner (audit F1). Custom roles may no longer use a system slug
     (`owner`/`admin`/`member`/`viewer`) or a level at or above admin's 80
     (service validation + `CHECK` constraints `roles_custom_slug_not_reserved`
     and `roles_custom_level_below_admin`); the migration renamed offending
     roles to `custom-<slug>` and clamped levels to 79. `hierarchy_level` is
     display order only.
   - The token's `role` claim is this team role; RBAC role slugs are never put
     in its place.

   Nothing may re-derive the role set from the label: the `role-sync` controller
   only restores the owner role of a tenant owner who lacks it, and reports (does
   not repair) active members with no role. It used to re-grant the label's
   system role hourly, which brought back roles administrators had removed.

8. **Role grants are bounded by the granter's own grants** (`accesscontrol/grant_guard.go`).
   Every path that changes a role set (assign, set, bulk assign, remove,
   invitation/created-user grants) or what a custom role carries (create,
   update) is checked in `RoleService` against the actor's roles in the
   database: only an owner may grant the owner role; anyone else may grant only
   roles whose permissions (and full data access) they hold, so nobody can raise
   their own privileges; **removal has the same ceiling** (`RemoveRole`, and every
   role `SetUserRoles` drops): nobody may take away a role they could not have
   granted, so a delegated role manager cannot strip admin from an administrator;
   only an owner may change an owner's roles, and the tenant's owner keeps the
   owner role. **Deleting a custom role has the same ceiling** (`DeleteRole`,
   owner decision 2026-10-02): `DELETE /api/v1/roles/{id}` needs
   `team:roles:delete` *and* every permission (and full data access) the role
   carries, so an administrator cannot delete an owner-built role holding
   owner-only permissions (403); owners may delete any custom role. The handler-level check
   (`assertCanGrantPermissions`) lets administrators through, so the service is
   the enforcement point. SCIM mappings, SSO/SAML JIT and the membership-role
   update can never produce `owner`.

9. **Owner/admin-only surfaces (owner decision 2026-10-02).** Sensor writes
   and keys, the audit log, billing, and other users' API keys are owner/admin
   only; peer administrators, audit-chain rebaseline and SCIM token mint/revoke
   are owner only; the platform administrator only bootstraps an
   organization's first owner. Members and viewers keep the member list and
   `sensors:read`. **Member emails are owner/admin only** (owner decision
   2026-10-02, superseding the earlier "emails stay visible"): the member list
   (`GET /api/v1/tenants/{tenant}/members?include=user`) omits `email` and
   `last_login_at` for anyone else and its `search` matches names only, so a
   search cannot confirm an address; ids, names and avatars stay for the
   assignee and owner pickers. Business-unit delete is owner/admin only.
   Role diff (migration `000246`):

   | Role | Removed |
   |------|---------|
   | member | `sensors:write`, `audit:read`, `settings:billing:read` |
   | viewer | `audit:read`, `settings:billing:read` |

   The viewer role is where every new member starts, so it holds only what
   reading the programme needs. Migration `001420` removed
   `scans:secret_store:read` (the stored scan credential list) and
   `team:assignment_rules:read` from it. The built-in roles nest
   (viewer within member within admin within owner);
   `permission.SystemRoles` lists them and `TestSystemRolePermissions_MatchSeed`
   keeps the seed equal to that list.

10. **Custom templates are trusted code (owner decision 2026-10-02).** A
    custom scanner template (nuclei especially) decides which hosts the sensor
    contacts and what it sends, so only owners and administrators author one:
    `scans:templates:write` (scanner templates) and `scans:sources:write`
    (rule sources, which the platform syncs from a git repository) are owner/admin only;
    migration `000262` removed both from member. Members and viewers keep
    `scans:templates:read` / `scans:sources:read` and pick approved templates
    for a scan by id (`scanner_config.custom_template_ids`). `POST
    /api/v1/commands` refuses a payload that embeds `custom_templates`
    unless the caller is an owner or administrator (403), even though members
    hold `commands:write`. Templates are still validated as above. The
    sensor-side half (custom-template traffic through the RFC-034
    scope-enforcing forwarder) is an RFC-034 follow-up.

    | Role | Removed |
    |------|---------|
    | member | `scans:templates:write`, `scans:sources:write` |

11. **Scan commands are owner/admin only and scoped (RFC-040 Q5 (c), owner
    decision 2026-10-03).** `POST /api/v1/commands` with `type: "scan"`
    makes a sensor scan whatever the payload names, so it is refused (403)
    for anyone but owners and administrators, although members keep
    `commands:write` for `health_check`. `collect`, `config_update` and `cancel`
    steer a sensor as well and are owner/admin only too. For an administrator the
    payload's `target`/`targets` go through the checks of a scan trigger
    (`scan.Service.GateCommandPayload`): the target validator with the
    private-range policy (internal addresses only inside a scan zone), active
    scope exclusions (a failed lookup refuses, fail closed), and zone routing
    (all targets in one zone, nothing uncovered, a pinned sensor assigned to
    that zone; the command is stamped with the zone). Any refused target
    refuses the whole command (400) instead of being dropped, targets nested
    in `config`, `scanner_config`, `context` or `step_config` are refused,
    and the stored payload carries the checked list. Every attempt is
    audited as `command.created`: `success` with sensor, zone and targets, or
    `denied` with the reason. Without the gate wired, scan commands answer
    500 (fail closed). While the organization's scan approval mode is On or
    Strict, every scan command is refused (409 `SCAN_APPROVAL_REQUIRED`,
    audited `denied`): no approval covers a command, so scans run from Scans
    or as an emergency run ([scan approval](scan-approval.md)).

### Known, deliberate gaps (do not "fix" without a decision)

- **Two admin oracles.** Permission-based `IsAdmin` (from the token) and live-DB
  team-role (`RequireTeamAdmin/Owner`) are separate mechanisms. They read the
  same team role, and a role change makes the token stale, after which
  `EnrichPermissions` re-derives `IsAdmin`/`role` from the database (see Security
  Consideration #2), so they no longer disagree after a demotion on the
  token-tenant chains. Unifying them onto live membership on every request
  (which would also fix `IsOwner` under OIDC) is a phased refactor —
  **deferred** because a missing membership middleware on any chain would 403 a
  whole route group.
- **Members without a scope row see nothing, in every organization.** The
  2026-10-02 per-organization choice (`everything` for existing
  organizations) was retired with the owner's signoff on 2026-10-04 (decision
  D2, see *Data scope* above). Do not add a fail-open mode back.
- **RLS is shadow-mode.** ~99 policies exist, 0 tables have RLS enabled. This is
  intentional (staged rollout), not a dead control. Tenant isolation is enforced by
  convention (`WHERE tenant_id = $n`) today; do not assume RLS backstops it.

## Remediator and Remediation lead

Two built-in team roles for the people who fix findings, so nobody needs a
custom role to start. An administrator gives them like any team role (the
member's role, an invitation, a directory group mapping), and Remediator may be the
role SSO or a verified domain gives newcomers. Nobody holds them until then:
existing members, invitations and defaults do not change.

| | Remediator (`remediator`) | Remediation lead (`remediation_lead`) |
|---|---|---|
| Reads, in their data scope | findings, assets, components, vulnerabilities, remediation tasks, SLA | same |
| Does | comments, starts and claims their own fix (`findings:fix_apply`), asks for a decision (`findings:request`) | same, plus assigns findings (`findings:assign`) and plans tasks (`findings:remediation:write`) |
| Never | closes, verifies, approves, dismisses, re-scores, tags, exports or deletes a finding; scans, sensors, integrations, settings, members | same |

- **Data scope.** Neither role has full data access. They see the findings
  assigned to them and those on assets their teams or they own; anything else
  answers 404 (see *Data scope*).
- **`findings:request`** asks for a false positive or a risk acceptance, and
  withdraws or repeats one's own request. It decides nothing: without
  `findings:approve` a request always waits for another person.
  `findings:write` includes it on every route.
- **Status route.** `findings:fix_apply` alone opens
  `PATCH /findings/{id}/status` for two moves of the caller's own finding,
  `confirmed` → `in_progress` and `in_progress` → `fix_applied` (with a note).
  The transition engine refuses every other target.
- An assignee must already be able to open the finding, so a remediation lead cannot
  widen what anyone sees.

`TestFixerRoles_AreBounded` pins both permission lists.

## Who can use AI

`internal/app/aiaccess`, spec `docs/specs/ai-access-list.md`. One list for each
organization says who can use AI. Nobody stands on it until an owner or
administrator adds them, and **owners and administrators are no exception**: the
gate reads the role a person holds, never the permission check they pass.

- Two roles of the organization, marked by `roles.ai_level`: `use` (ask, large work,
  chat, an own AI application) and `work` (also, the AI takes what is assigned to
  the person). A person or a group holds them (`user_roles`,
  `group_role_bindings`); the highest of several ways counts. They carry no
  permission, are no membership by themselves, and are never held by a service
  account.
- The gate is `requireAI(aiaccess.Use)` beside the permission checks of every route
  that makes the AI work, and at the end of the chain of `/api/v1/mcp`. It fails
  closed: an unreadable list is a 500, no role is `403 AI_ACCESS_REQUIRED`. An API key
  and a connected application count by the person they belong to, the key of a
  service account by the person accountable for it (`service_owner_id`), as long as
  they are an active member with an AI role; that adds no permission and no data.
  `TestAIAccess_EveryRouteIsDecided` fails when a new route under the AI's paths is
  not decided. The assistant asks again while an answer is written.
- Work in the background asks before each run: `aitriage.RequesterRights.UsesAI`,
  `Holds` for a large check. It is held, not dropped.
- The roles stand in no role list and are refused by every route that changes roles.
  Adding or inviting a person to a group that holds one, or switching such a group
  on, asks what the list asks, with a recent sign-in. Whoever may not hears whom to
  ask (`403 AI_ACCESS_NOT_ALLOWED`); nobody is added without AI in silence.
- Somebody with `ai:access:manage` who is no owner or administrator gives at most the
  level they have (`403 AI_ACCESS_LEVEL_TOO_HIGH`), and changes neither their own entry
  nor that of an owner or administrator. They give AI to no group from the company
  directory, no group they are in and none with an owner or administrator in it. One
  entry that is not theirs refuses the whole change; the reasons are named only to a
  caller with `team:members:read` and `team:groups:read`. Checked in the transaction
  that writes (`aiAccessMayChange`). They always may take away, within these limits.
- The role gives no right on data. Both are asked: the list, and what the person may
  open and do.

| Route | Who |
|---|---|
| `GET /organization/settings/ai/access`, `GET .../access/candidates`, `GET .../access/recent-users`, `GET .../access/not-listed` | `ai:access:manage` |
| `PATCH /organization/settings/ai/access` | `ai:access:manage`, step-up |
| `GET /me/ai-access` | every member, about themselves |

## Role templates

The built-in roles (`permission.SystemRoles`) are deliberately few: **owner,
admin, member, remediation lead, remediator and viewer**. Every other role is a custom role
of the organization, usually created from a **role template**
(`permission.RoleTemplates`, `GET /api/v1/roles/templates`, `team:roles:read`;
design: RFC-095). A template is a starting point and grants nothing. Creating
a role from one is an ordinary `POST /api/v1/roles` with `template_id`: the
grant ceiling, the admin-only refusal and the audit apply, so a template never
lets anyone build a role above their own grants.

| Template | Name | For | Full data |
|---|---|---|---|
| `security-analyst` | Security analyst | triage, assignment, remediation tasks, verification, threat intelligence, leaked credentials; asks for risk acceptance; does not scan | no |
| `vulnerability-manager` | Security lead | everything the analyst does, and assignment rules, scans, cycles, exports, reports, organization-wide saved views | no |
| `risk-approver` | Risk approver | approves risk acceptance, exposure dispositions and suppressions, compliance | no |
| `external-tester` | External tester | a tester from another company: only the campaigns they are a member of | no |
| `appsec-engineer` | Application security engineer | code and dependency scanning, application findings, the CI gate | no |
| `validation-engineer` | Tester | pentest campaigns, simulations, control tests, targeted scans, retests, methodology checklists and attacker profiles; never changes or approves scope | no |
| `researcher` | Bug hunter | bug-bounty programs, scans and findings of their programs (RFC-065); no sensor access since v2 (migration `002905` removes `sensors:read` from existing copies) | no |
| `executive` | Executive | dashboards, cycle outcomes and reports; less than viewer | no |
| `program-lead` | Program owner | cycles, priority rules, SLAs, approvals (risk, exposures, suppressions, scope, scan runs), organization dashboards | yes |
| `auditor` | Auditor | read-only evidence, the audit log and exports | yes |
| `scan-operator` | Scan operator | scans and scan workflows on approved scope; offered as an addition to another template | no |

Each template has a `group`: `first` (the first four), `more`, `addon`
(`scan-operator`) or `retired`. A **retired** template is not offered
(`offered: false`) and says what to use instead (`replaced_by`, a template id or
the slug of a built-in role):

| Retired | Use instead |
|---|---|
| `bounty-triager`, `threat-intel-analyst`, `detection-engineer` | `security-analyst` |
| `validation-lead` | `validation-engineer` |
| `ci-integrator`, `sensor-operator` | built-in `viewer` |
| `remediation-owner` | built-in `remediator` |
| `remediation-lead` | built-in `remediation_lead` |

Roles and teams made from a retired template keep it and its permissions, and a
team that carries one can still save its access. Starting something new from one
answers 400 `ROLE_TEMPLATE_NOT_OFFERED`. "Already carries" is what is stored when
the request arrives. A template id is never removed from the catalog and never
given another meaning. Spec: [role-templates](../specs/role-templates.md).

**Versions.** Each template has a version. A role created from a template
records the template id, the version and the template's permissions at that
version (`roles.template_id`, `template_version`, `template_permissions`).
A later change to the template never changes the role. When the catalog has a
newer version, the role's responses carry `template.update_available` and the
difference (in `GET /api/v1/roles/{id}` and the role list); an editor applies it with
`POST /api/v1/roles/{id}/template/apply {version}` (`team:roles:write`). The
update adds what the template added and removes what it removed, keeps the
role's own edits, never changes full data access, and goes through
`UpdateRole`, so the editor ceiling and the team-binding guard apply. A
version other than the one the editor reviewed answers 409.
`TestRoleTemplates_VersionPinned` pins each template's version to a digest of
its grants, so a grant change without a new version fails CI.

**Summaries.** Role and template responses carry `summary`: a risk tier
(`critical` for owner and admin; `high` for full data, people, roles, keys,
settings or secrets; `medium` for any change, scan run or approval; `low` for
reads), the reasons, and per product area whether the role views or changes
it (`permission.Summarize`). The console shows these instead of a permission
count.

Unit tests (`templates_test.go`) keep the templates honest:
- every permission is in the catalog and none is admin-only;
- **separation of duties** holds:
  - fix applied and verify are never together;
  - approve is never with status, triage, bulk or fix;
  - suppression write is never with suppression approve;
  - scope write is never with scope approve or exclusion approve;
  - scan write is never with scan approve;
  - fix applied is never with severity;
- no template administers the organization or deletes anything;
- only `program-lead` and `auditor` see all data;
- `auditor` and `executive` are read-only, and `executive` is within viewer;
- `external-tester` holds no organization-wide findings, exposures, members or scans;
- the CI gate policy and break-glass stay with `appsec-engineer`;
- `researcher` comments but never re-scores or approves;
- `scans:execute` never comes without `scans:write` (or `assets:write`), since a run needs both;
- a replacement holds everything the retired template held, except what the test lists, and
  `vulnerability-manager` everything `security-analyst` holds;
- `security-analyst` never holds `scans:write` or `scans:execute`.

Two tests in `internal/authzdoc` (`templates_test.go`) read the route gates
from the router source: every permission a template grants opens at least one
route the template passes (or is checked in a handler), and each template
passes the routes of its daily work and fails the ones separation of duties
keeps from it. A route that moves or changes its gate fails them, so the
templates are reviewed with the route.

`TestRoleTemplates_CreationIsBoundedByTheCreator` checks two things: the owner can create every template, and a delegated role manager can create only the templates their own grants cover.

## Granular permissions enforced (D-4, migrations 000771/000772)

Thirty permissions were defined, seeded and shown in the role editor, yet no
route checked them. Each is now either enforced or removed.

**Enforced on top of the route's existing gate** (`RequireAll(old, new)`, so no
role gains anything). Migration 000771 grants the new permission to every role,
system or custom, that held the old gate, so every role keeps its
abilities. An administrator can now remove the new permission
from a custom role to deny that one action.

| Permission | Routes | Old gate |
|---|---|---|
| `assets:import` | `POST /assets/import/csv`, `POST /findings/imports` (with `findings:write`) | `assets:write` |
| `scans:execute` | `POST /scans/{id}/trigger`, `POST /scans/quick` | `scans:write` / `assets:write` |
| `scans:workflows:execute` | `POST /scan-workflows/{id}/runs` | `scans:workflows:write` |
| `ai:runs:read` | `GET /findings/ai-triage/config`, `GET /ai/runs/{id}`, `GET /ai/agents*`, reading AI checks (`GET /findings/ai-checks*`). **Not** for an AI's answer on a finding: whoever may open the finding reads it, as a colleague's comment (`GET /findings/{id}/ai-triage*`, `GET /findings/{id}/ai/runs` without what was sent and what it cost, `GET /findings/ai-triage/requests` with `findings:read`; `PUT /findings/{id}/ai-triage/look` with `findings:write`, a signed-in person). A pentest campaign's client gets none of it, as of the team's comments | `findings:read` |
| `ai:work:assign` | `POST /findings/{id}/ai-triage`, `POST /findings/ai-triage/bulk` (deprecated, sunset 2027-01-15; also `findings:bulk_update`). Both work only once an organization administrator turned AI triage on (`PUT /tenants/{tenant}/settings/ai`, team admin, `settings:write`, step-up) | `findings:write` |
| `ai:work:assign_own` | `POST /agent-work` (with `findings:read` and `ai:work:assign`): give findings to an AI agent the person connected. Every role with `ai:work:assign` got it | new |
| `ai:settings:read` | reads of the AI settings, limits, queue, masking and rules for applications | new, owner and administrator |
| `ai:settings:limit` | the five AI limits, tightening only; taking back real data, secrets, evidence and finding details | new, owner and administrator |
| `ai:access:manage` | the list of who can use AI, within the limits under "Who can use AI". Privileged: only the owner binds a role with it to a team | new, owner and administrator |
| `ai:connections:manage` | see, end and narrow everybody's AI connections. This one and the three above are for a person in a session: never an API key, an AI application, an AI agent or a service account (`permission.PersonOnly`) | new, owner and administrator |
| `findings:exposures:read` | `GET /exposures`, `/{id}`, `/stats`, `/{id}/history` | `findings:read` |
| `findings:exposures:write` | `POST /exposures`, `/ingest` | `findings:write` |
| `findings:exposures:triage` | `POST /exposures/{id}/resolve`, `/reactivate`, `/start-progress` (with `findings:write`), `PATCH /exposures/{id}/severity` (with `findings:severity`), `/accept`, `/false-positive` (with `findings:approve`) | as listed |
| `findings:exposures:delete` | `DELETE /exposures/{id}` | `findings:delete` |
| `integrations:scm:read` | `GET /integrations/scm` | `integrations:read` |
| `integrations:scm:write` / `:delete` | create/update / delete of an SCM-category integration (checked in the handler) | `integrations:manage` |
| `team:groups:assets` | `POST/PUT/DELETE /groups/{id}/assets*` | `team:groups:write` |
| `team:read` | `GET /tenants/{tenant}` | membership |
| `team:members:read` | `GET /tenants/{tenant}/members`, `/members/stats`, `/invitations` | membership |
| `settings:read` | `GET /tenants/{tenant}/settings`, admin `GET .../settings/*` | membership / team admin |
| `team:update` | `PATCH /tenants/{tenant}` | team admin |
| `team:members:write` | member add/role/suspend/reactivate/remove, admin-created users and setup links | team admin |
| `team:members:invite` | create/resend/delete invitations | team admin |
| `settings:write` | every `PATCH/PUT/POST .../settings/*`, always together with the owner or administrator role (`RequireAdmin`; owner-only ones stay owner-only). A custom role holding `settings:write` alone changes no organization setting; `TestOrganizationSettingsWritesNeedAdminRole` keeps every settings write route on this rule | team admin / owner |
| `team:delete` | `DELETE /tenants/{tenant}` | team owner |

`/tenants/{tenant}/...` routes name the tenant in the path, which may differ
from the credential's tenant, so they use `RequireTenantPermission`: the
caller's permissions are resolved **in the path tenant** (owner passes); a
permission held in another tenant never counts. Every member could read the
organization, its members and its settings, so 000771 also grants
`team:read`, `team:members:read` and `settings:read` to every existing custom
role. A custom role created later needs them explicitly for those reads.

**Governed classification.** `PATCH /findings/{id}/classify` (needs
`findings:severity`) sets the CVE, CVSS, CWE and OWASP ids. A non-empty CVE is
accepted only on a finding of type `vulnerability` (422
`CLASSIFY_CVE_NOT_APPLICABLE` for a secret, misconfiguration, compliance, web3
or license finding). A change of the CVE that lowers the finding's risk tier
(it drops its KEV standing, or its P0 priority, which is derived from the CVE)
also needs `findings:approve` (403 `CLASSIFY_LOWERS_RISK`); the tier after the
change counts the new CVE's KEV membership and no priority class. Each change
writes a `metadata_updated` timeline entry (`field: classification`, old and
new values) and the audit action `finding.classified`. A request that changes
nothing writes neither.

**Split from `findings:write` (migration 001534).** `findings:severity` gates
`PATCH /findings/{id}/severity` and `/classify`; `findings:comment` gates
finding comments (`POST/PUT/DELETE /findings/{id}/comments*`) and comment
reactions (`/comments/{comment_id}/reactions*`). The migration granted both to
every role that held `findings:write`, except that the built-in Researcher role (now the `researcher` template, RFC-095)
gets `findings:comment` only (researchers report and discuss; triage owns
severity). A custom role without `findings:severity`
(the remediation-owner template) can fix and discuss a finding but not
re-score it.

`findings:export` gates the server-side findings export (RFC-048, #1058); `assets:export` is kept for the planned asset export of the same RFC and is not removed.

**Removed** (000772):

| Permission | Why it is meaningless |
|---|---|
| `compliance:frameworks:write` | Frameworks are a read-only seeded catalog; no API writes them. |
| `compliance:reports:read` | No compliance report API; the page is a redirect. |
| `findings:policies:*` | The policies module was retired (000215) without ever having routes. |
| `settings:billing:read`, `settings:billing:write` | No billing API or page. |

## Access review

`/api/v1/organization/access-reviews/*` needs the owner or administrator role
**and** `team:members:read` / `team:members:write`; API keys are refused; the
CSV export also needs a recent sign-in. Nobody decides their own row, and the
review never changes access ([access-review.md](access-review.md)).

## Team role bindings

A custom role bound to a team is held by every active member of the team.
`v_user_role_grants` (direct `user_roles` plus `group_role_bindings` through
active teams and memberships that have not ended) is the one answer to "which
roles does this person hold". Permissions, full data access (the data-scope
bypass, notification audiences, the grant ceiling) and the member access
report all read it.

| Rule | Enforcement |
|---|---|
| Only custom roles of the same organization bind | composite foreign keys `(group_id, tenant_id)` and `(role_id, tenant_id)`: a built-in role (tenant_id NULL) or another tenant's role or team cannot be stored |
| Binding is a grant | `POST/DELETE /api/v1/groups/{groupId}/roles` need `team:roles:assign` and `team:groups:write`; the actor must hold every permission of the role (and full data if it has it) and, without full data access, every asset of the team (D13) |
| Membership of a team that carries roles is a grant | adding, extending or removing someone needs the same ceiling for each bound role; nobody but the owner adds themselves (403 `TEAM_SELF_JOIN`) |
| No self-elevation through one's own team | a non-owner who is a member of a team (its creator joins it as its owner) cannot give it roles: adding presets or turning on a team that carries roles is refused with 403 `TEAM_SELF_MEMBER`; the organization owner can |
| Privileged roles are the owner's | a role with full data access or a permission in `permission.PrivilegedPermissions` (member, team, role, API key, secret store or settings administration) is bound, unbound, its team's membership changed, or an existing bound role made privileged, by the owner only, with a recent sign-in |
| External members | never hold a full-data role through a team (refused on add and on bind, `ErrExternalTeamFullData`); the refusal names the outside members (`details.outside_members`) only to a caller holding `groups:read`, and the team detail (`groups:read`) lists them (`outside_members`, `carries_full_data`) so the web turns full-data choices off before the request |
| Limits | at most 10 roles per team; a bound role cannot be deleted (409 `ROLE_IN_USE`) |
| Freshness | every bind, unbind, add, remove, end-date change, expiry and role edit invalidates the affected members' cached permissions (role edits fan out to direct and team holders). The clear comes right after the stored change, before any later step that can fail; a team whose member list cannot be read is not deleted or switched; an end date clears even when the membership row could not be removed. A clear that fails (Redis away) is logged and does not undo the change: the old permissions can then be served from the cache until the entry ends, at most 5 minutes after it was written |
| Audit | `role.assigned` / `role.unassigned` on the team (metadata `binding=team`, the role, `privileged`, member count), High, Critical when privileged |

Team roles, the administrator bypass and the owner invariants are unchanged:
they read the built-in roles only, and those never bind.

### Team access presets (RFC-127)

A team carries access without anyone managing roles. `PUT /api/v1/groups/{groupId}/access`
sets the team's **presets** (role templates) and **scope mode** (`specific`, or
`all_assets`). Each preset is a **managed role**: a custom role with
`roles.managed_group_id` set, bound to its team. "All assets" is a managed role
with full data access and no permissions, so the data-scope engine, notification
audiences and the full-data guards read it exactly like `has_full_data_access`.
`v_user_role_grants` is unchanged; `GET /api/v1/users/{userId}/team-access` lists
what a person inherits and from which team.

`POST /api/v1/groups` also takes `access` and `members`. The same rules apply,
all checked before the first write, and the team, its managed roles and its
members are written in one transaction. The creator is not put into a team that
carries access unless they are the organization's owner.

| Rule | Enforcement |
|---|---|
| A managed role is changed only through the team's access | `ErrManagedRole` on update, delete, assign, invitation roles, bind and unbind; triggers refuse a `user_roles` row and a binding to another team; deleting the team deletes its managed roles |
| Hidden from the Roles list | `RoleRepository.ListForTenant` excludes managed roles; the team lists them (`managed: true`) |
| Setting access is a grant | `team:roles:assign` and `team:groups:write`; the actor holds every permission of a preset they add or remove, and without full data access every asset of the team; a non-owner member does not add roles to their own team |
| Privileged teams are the owner's | a team is privileged when a role of it is (all assets, or a privileged permission): only an owner sets its access or changes the team (rename, deactivate), with step-up; audited at critical severity |
| Membership of a privileged managed team | needs `team:members:write` on top of `team:groups:members` and the grant ceiling; a team lead without it is refused (`ErrPrivilegedTeamNeedsMembersManage`). Teams that carry a privileged role bound by hand stay owner-only |
| Outside members and service accounts | never join, and never receive, an all-assets team (`ErrExternalTeamFullData`); an outside invitee to a team with elevated access counts as above member for the outside-member two-factor rules |
| Owner and admin | never granted through a team (only custom roles bind) |
| Versioning | the managed role records the template version; `POST .../access/upgrade` applies the current permissions when the editor confirms the version they reviewed (409 otherwise); full data access is never changed by an update |

## Service accounts

An integration acts as a **service account**: a user of kind `service`
(migration `service_accounts`) that belongs to one organization, has a person
accountable for it (`service_owner_id`, the creator), and never signs in.

| Rule | Enforcement |
|---|---|
| Never signs in | no password and no federated identity (CHECK on `users`); its address is on the unroutable `service-accounts.invalid` domain; no set-password link is issued for it |
| One organization | trigger on `tenant_members`: a service account is a member of its own organization only |
| Never owner, administrator or full data | trigger on `tenant_members` (label) and on `user_roles` (owner, admin, any full-data role); the role grant guard refuses the same (`ErrServiceAccountRoleCeiling`); a team carrying a full-data role refuses it as it refuses an external member; turning on `has_full_data_access` for a role a service account holds, directly or through a team, is refused (`UpdateRole` and a `BEFORE UPDATE OF has_full_data_access` trigger on `roles`) |
| Starts with nothing | created with no role: roles come from the role APIs (grant ceiling) and teams; data scope from teams |
| Acts through keys | keys are minted for it with `POST /api/v1/service-accounts/{id}/api-keys` (`user_id` = the account); each scope must be held by the person minting it, and at request time a key carries only the scopes the account still holds, within its data scope; keys are read-only on the REST API, except an import-only key (`access: "import"`, owner or administrator only), which reaches only the finding upload and its result (`api-keys.md`, "Import-only keys"); no key reaches `/api/v1/service-accounts` |
| Keys outlive their minter? No | the active keys a person minted for service accounts are revoked (audited, `revoked_by` = the acting administrator) when that person is offboarded or leaves, is suspended, is demoted from administrator or owner to member or viewer, or loses `service_accounts:manage` because a custom role was removed from them (and no other role or team gives it back); the demotion revoke commits in the same transaction as the role change, so a failed revoke refuses the change; the access report lists the keys first (`service_account_keys`) and the offboarding result and the audit event count them (`revoked_service_account_keys`) |
| Removal | `DELETE /api/v1/service-accounts/{id}` removes the account with its roles, team memberships and keys at once |

A team binding is held to the same ceiling in both orders: binding a full-data
role to a team that has a service account, and adding a service account to a
team that has one bound, are refused by the service and by triggers on
`group_role_bindings` and `group_members`.

Routes: `GET /api/v1/service-accounts` (`team:members:read`), `POST` and
`DELETE /{id}` (`service_accounts:manage`, held by owners and administrators; a
custom role may carry it, and team:members:write alone no longer creates or
deletes an integration identity). Its keys:
`GET /{id}/api-keys` (owner or administrator only, plus `team:members:read` and `integrations:api_keys:read`),
`GET /{id}/api-keys/reach` (`service_accounts:manage` and `integrations:api_keys:write`: how
many assets a new key of the account would read),
`POST /{id}/api-keys` (`service_accounts:manage` and `integrations:api_keys:write`, recent
sign-in) and `DELETE /{id}/api-keys/{key_id}` (`service_accounts:manage` and
`integrations:api_keys:delete`, recent sign-in). Another organization's account, a person,
or a key that is not the account's reads as not found. Creation and deletion
are audited (`user.created` / `user.deleted`, metadata `kind=service`;
`api_key.created` / `api_key.deleted` for keys).

## CI invariants that keep this from drifting

The generated [authorization reference](authorization-reference.md) (role and
permission matrix, personas, one page per feature) is built from the same
sources; `TestEveryRouteIsClassified` fails on a route that belongs to no
feature or says nothing about its authorization. Refused permission and team
role gates name what was missing in the 403 `details`.

These tests fail the build if the model erodes. Treat them as executable spec:

| Invariant | Test | What it guarantees |
|-----------|------|--------------------|
| **Every route is gated or explicitly allowlisted** | `tests/unit/route_authz_coverage_test.go` (AUTHZ-02) | A go/ast walk of `routes/*.go` resolves chi `.Group` nesting + inherited gates; any route with no `Require*`/`RequireTeam*`/`RequireRole` and not in `allowlistPrefixes` fails the build, naming the route. Removing one `Require(...)` → red. |
| **A mutating route behind a read gate is declared** | `tests/unit/route_write_least_privilege_test.go` | Reads the gates of every POST, PUT, PATCH and DELETE route from the route permission map. A route a holder of only `:read` permissions passes (no role gate, every required permission a read, a read in every any-of group) fails the build unless `inHandlerAuthz` lists it with its kind and the rule really applied: `read-only` (a read with a request body, nothing saved), `self` (the caller's own record) or `in-handler` (the handler or service checks a write permission, an ownership or a campaign role). An entry whose route is gone or now has a write gate also fails, and the list has a ceiling, so it only shrinks. A new mutating route takes its least-privilege write permission; registering one is a security review. |
| **Every permission gates something** | `tests/unit/permission_checked_test.go` | The inverse: a permission in the catalog that no code under `internal/` or `cmd/` references fails the build (the role editor would offer a capability that does not exist), unless it is listed in `reservedPermissions` with its decision (today `assets:export`, kept for server-side asset export). Each permission string has exactly one Go constant. |
| **Go permission registry ≡ DB seed** | `tests/unit/permission_catalog_sync_test.go` (AUTHZ-17) | Parses the seed migrations and asserts set-equality with `permission.AllPermissions()`. A permission added to code but not seeded (or vice-versa) → red. |
| **No tenantless by-id statement on a tenant-scoped table** | `tools/lint/tenantsql` (D-11) | Folds the SQL each `internal/infra/postgres` function sends and fails on `WHERE id = $n` against a table with a `tenant_id` column when the statement has no tenant predicate, unless the method is named `...ForPlatform`/`...Unscoped` (never callable from an HTTP handler) or the shrink-only `allowlist.txt` records why. See `tools/lint/tenantsql/README.md`. |
| **Every route with a path id declares its tenant isolation** | `tests/unit/route_tenant_isolation_test.go` | Per path prefix: `tested` (named cross-organization tests that must exist), `sql` (declared: the tenant comes from the token and the store's by-id statements carry a tenant predicate, `tenantsql`) or `none` (not organization data, with the reason). A route added after the guard (not in `testdata/tenant_isolation_baseline.txt`, which only shrinks) needs its own entry naming a cross-organization test or stating why an id alone is safe. See "Cross-organization isolation tests". |
| **An id of organization A answers as an unknown id to organization B, and changes nothing** | `internal/server/xorg_*_db_test.go` | The real router, services and a migrated database, with a token of B: bulk and by-id routes, the exploration leads, evidence items, scan windows and the connector "scan now", and the live WebSocket channels. |
| **"All read" selects view-only permissions only** | `pkg/domain/permission/read_scope_test.go` | `permission.IsViewOnly` (a read scope that is not a secret read) is the one classification of a read; `GET /api/v1/permissions` and `/permissions/modules` send it as `view_only`, and the role editor's "All read" selects and counts exactly those (a permission without it counts as a change). The test fails when an approve, fix-apply, reveal, people, role, key, settings, scan-run or secret permission lands in the view-only set. |
| **Every referenced permission exists** | `tests/unit/permission_references_exist_test.go` | Every value in `module.ModulePermissionMapping` (sidebar/bootstrap), every `permission.X` constant used in api Go code, and every value of the web `Permission` object (`web/src/lib/permissions/constants.ts`) is in `permission.AllPermissions()`. A reference to a permission no role can hold (which silently hides a module from every non-admin) → red. |
| **Routes answer as their gates say, per principal and organization** | `tests/authzmatrix` (nightly `api-authz-matrix.yml`, `make -C server authz-matrix`) | Dynamic: seeds two organizations through the public API (owner, admin, member, viewer, custom roles, a data-scoped member, a group-derived role, a suspended member, API keys, a sensor, no credential) and sends every route as every principal, with its own and with the other organization's ids. A refusal where the gate admits, a pass where it refuses, a 2xx write with another organization's ids, or another organization's (or out-of-scope) ids in a response body fails the run, unless `testdata/allowlist.tsv` records why. Scenario tests cover the role-management API (ceilings, owner rules, invitations, API keys, four-eyes, step-up, how fast a grant or revocation applies). See [Authorization matrix suite](#authorization-matrix-suite). |

Each module in `ModulePermissionMapping` names the permission its routes gate
on, so the sidebar and the API agree (for example Attack Surface → `assets:read`,
CTEM Cycles → `ctem:cycles:read`, Scan Pipelines → `scans:workflows:read`).

## Authorization matrix suite

`server/tests/authzmatrix` (build tag `authzmatrix`) checks the running API
against the model above. `ci/run.sh` starts Postgres and Redis on 127.0.0.1
(tmpfs), applies the migrations, builds and starts the API from the same tree,
runs the suite and removes everything.

- **Expected outcome** per route and principal comes from the route gates in the
  source (`internal/authzdoc`), the API key rules (read-only, never a team role,
  denied prefixes, scopes narrowed to the creator) and a short table of checks
  handlers add after the gate. Routes with their own credential (sensor
  protocol, SCIM, CI run tokens, webhooks, OAuth, invitations) and public
  endpoints are not judged by the gate; their bodies are still checked.
- **Cells**: reads with the organization's real ids (harvested from its list
  routes), writes with fresh random ids and an empty body (a write that passes
  its gate finds no row), then the same route with the other organization's ids
  and, for data-scoped principals, with an asset or finding outside their scope.
  Writes that would end the principal's own session or membership are covered
  by the scenario tests with throw-away accounts instead.
- **Allowlist** (`testdata/allowlist.tsv`): one line per reviewed exception, with
  a reason. A confirmed issue is listed as `known:<report id>` and skipped until
  its fix lands; the line carries no description.
- **Report**: `MATRIX_REPORT=<file.json>` writes the cells (`-reads`, `-writes`)
  and the scenario steps (`-scenarios`).

## How to … (recipes that stay inside the invariants)

### Add a new permission

1. Add the constant to `pkg/domain/permission/permission.go` **and** include it in
   `AllPermissions()`.
2. Add the same string to the DB seed (a new numbered migration under
   `migrations/` — additive `INSERT ... ON CONFLICT DO NOTHING`, with a matching
   `.down.sql`).
3. Add the string to the UI permission constants so the frontend can gate on it.
4. Map it into the default roles that should hold it (`role_mapping.go` + seed).
5. `go test ./tests/unit/...` — the catalog-sync test proves 1↔2 agree.

### Gate a new route

- Attach the least-privilege permission at registration:
  `r.POST("/", h.Create, middleware.Require(permission.FooWrite))`.
- For team-management routes under `/tenants/{tenant}`, use `RequireTeamAdmin()` /
  `RequireTeamOwner()` (live membership) instead of a permission.
- If the whole route group belongs to a product module, wrap it with
  `ModuleGate.RequireModule(moduleID)` **in addition to** (never instead of) the
  permission gate.
- If the route is legitimately unauthenticated or self-scoped (auth, `/users/me`,
  agent-key, SCIM, webhook, admin-realm, health), add it to `allowlistPrefixes` in
  `route_authz_coverage_test.go` **with a reason comment** — that is the only way to
  pass the coverage gate without a gate, and it forces the decision to be explicit.

### Enforce object-level (row) authorization

Permission gates answer "may this user do this *kind* of thing"; they do **not**
answer "may they touch *this* row". For that:

- Always scope repository reads/writes by `tenant_id` (every mutating query must
  carry `AND tenant_id = $n` — see `ScanRepository.Update`, AUTHZ-10). Do not trust
  an id from the URL to already be tenant-scoped.
- For non-admin data-scope narrowing, use `datascope.Enforcer` (inject it with
  `SetDataScope`): `AssertAsset`/`AssertFinding` for by-id paths (deny =
  `ErrNotFound`), `Filter`/`FilterFindings` for bulk ids, and `Resolve` + an
  SQL predicate from `postgres.dataScopeCond` for lists. New routes under
  `/assets/{id}` or `/findings/{id}` are guarded automatically. Add any new
  asset-bound list to the coverage table in *Data scope*.
- Never authorize a mutation off the request body's tenant/owner fields — derive the
  principal's tenant from the authenticated context (or, for agents, from the agent
  key), never from client-supplied data.

## Web console: mutating controls follow the route table

The web console shows a mutating control (Save, Delete, Add, Test, Sync) only
when the caller passes the gate of the API route it calls. The gates come from
`web/src/config/api-route-permissions.json`, which
`tests/unit/route_permission_map_test.go` generates from the route source
(`make generate` at the repository root; the file is not committed, so it
cannot go stale, and CI and image builds generate it before the web build). Components call `useCanMutate("METHOD /path")`
(`web/src/lib/permissions/can-mutate.ts`) instead of picking a permission by
hand, which is how about 15 settings controls drifted from the API (shown and
then 403, or hidden although allowed). This is UX only; the API gate stays the
authority.

## Cross-organization isolation tests

The gates above ask who may call a route. These tests ask the other question:
what does an owner of organization B get when they send the ids of organization
A. `server/internal/server/xorg_*_db_test.go` boots the real composition (the
repositories, services, handlers, `routes.Register`, authentication and the
tenant middleware chain) against a migrated test database and Redis, seeds two
organizations, signs real access tokens and sends requests.

For every case:

1. B sends the request with A's ids and, as the reference, the same request with
   fresh random ids. The status and the body (ids and timestamps normalised)
   must be identical: a foreign id is not told apart from an unknown one (no
   403 that confirms existence, no per-item error that does), and nothing of A
   (every row A owns carries a marker in its name) appears.
2. A digest of every tenant-owned table's rows for A is compared before and
   after: a request of B changed nothing of A's, in any table it could reach.
3. After all of B's attempts, A sends the same request: it must succeed and not
   answer "not found", so a 404 for B proves isolation and not a malformed
   request. A case whose control fails is a test failure.
4. Mixed cases pair B's own row with A's id (a run of A through B's scan, an
   evidence item of A on B's finding, A's asset into B's team, A's asset to B's
   connector) to cover the joins that carry two ids.

Covered today: scans (bulk activate, pause, disable, delete; detail), asset
groups (bulk update and delete), scope targets and exclusions (bulk delete),
findings (bulk status, assign, by filter, AI triage; detail, status, assign,
severity, delete), assets (bulk status and sync; detail, update, archive,
delete), remediation tasks and suggestions (approve, bulk approve), approvals
and group exceptions, scan runs, saved views, dashboards, API keys, integration
webhooks and signing secrets, roles (bulk members), teams (bulk assets),
branches, exploration leads (approve, dismiss), evidence items, scan windows
(policies, overrides, evaluation of asset ids) and the connector "scan now".

Live channels (`/api/v1/ws`): a socket bound to A cannot subscribe to B's
tenant, user, finding, triage or run channels, and receives nothing published
for B, including after the same person has switched to B (their B session is
another socket). An owner has no data-scope rows, so a finding channel is
refused unless the finding exists in the caller's organization
(`FindingInTenant`).

Getters take the tenant: `scanrun.Service.GetRunWithSteps`,
`GetTemplateWithSteps` and `integration.IntegrationService.GetIntegration`
and `GetIntegrationWithSCM` answer "not found" for another organization by
signature, so a new caller cannot forget the check.

To run them: `DATABASE_URL` (a `*_test` database, migrated) and `REDIS_HOST` /
`REDIS_PORT` (or `XT_REDIS_PORT` for a local Redis on 127.0.0.1), then
`go test -race -p 2 ./internal/server/ -run TestCrossOrg`.

Not yet covered by a cross-organization test (declared `sql` in the registry):
the prefixes listed in the log of `TestEveryIDRouteDeclaresItsTenantIsolation`.
Services that take bare ids and rely on the handler having checked the parent
first: the branch service (`GetBranch`, `DeleteBranch`, `GetDefaultBranch`,
`SetDefaultBranch`: `ensureRepoOwnedByTenant` in the handler, tested through the
routes), `scanrun.Service.GetSteps`, `asset.AssetService.GetRepositoryExtensionsByAssetIDs`
and `tool.Service.GetTool`.
