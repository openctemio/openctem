# SCIM 2.0 Provisioning

> Inbound user lifecycle: a tenant's IdP (Okta/Azure AD) creates, reads, and
> **deactivates** users in OpenCTEM over SCIM 2.0. RFC-009 Phase 9a/9b.

## Why

Before SCIM, users were created on first SSO login (JIT) or by manual
invitation, and offboarding only took effect when a session/JWT expired. SCIM
lets the IdP push the full lifecycle — most importantly **immediate
deprovisioning** (deactivation suspends the tenant membership, which revokes
sessions and clears the permission cache in the same call).

## Auth — per-tenant bearer token

The organization owner mints a SCIM token (shown once); the IdP presents it as
`Authorization: Bearer <token>` on every `/scim/v2` request.

- Tokens are stored as **peppered HMAC-SHA256** hashes (`crypto.HashTokenPeppered`,
  pepper = `APP_ENCRYPTION_KEY`) — a DB leak without the pepper can't be
  brute-forced. The plaintext (`oct_scim_…`) is returned only at creation.
- `middleware.SCIMAuth` validates the token and puts the **resolved tenant id**
  in context. One token = one tenant, so every SCIM handler is tenant-isolated
  by construction — the tenant is never read from the request body.
- While the organization's sign-in is locked, or when the lock cannot be read,
  `middleware.SCIMLockGate` answers every request 503 with `Retry-After`
  ([organization-sign-in-emergency-off.md](../specs/organization-sign-in-emergency-off.md)).

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/api/v1/scim-tokens` | JWT, owner/admin | list a tenant's SCIM tokens; `paused_since` while the sign-in is locked |
| POST | `/api/v1/scim-tokens` | JWT, **owner only**, step-up | mint (`expires_in_days` 1–365, required) |
| DELETE | `/api/v1/scim-tokens/{id}` | JWT, **owner only** | revoke a tenant's SCIM token |
| POST | `/api/v1/scim-tokens/{id}/rotate` | JWT, **owner only**, step-up | mint a replacement (shown once); the old token stops within 24 h |
| GET | `/scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | SCIM bearer | discovery |
| GET | `/scim/v2/Users?filter=userName eq "x"` | SCIM bearer | list / filter (`startIndex`, `count` at most 200) |
| POST | `/scim/v2/Users` | SCIM bearer | provision (find-or-create user + membership) |
| GET/PUT/PATCH/DELETE | `/scim/v2/Users/{id}` | SCIM bearer | read / replace / patch-active / deprovision |

### Token lifetime and rotation

A SCIM token can create, suspend and re-role every member, so it expires
like an API key:

- **Lifetime.** `POST /api/v1/scim-tokens` requires `expires_in_days`, 1 to
  365 (`scimtoken.ValidateLifetimeDays`); `scim_tokens.expires_at` is NOT NULL
  (migration `003300`). An expired token answers 401 like an unknown one
  (`TokenService.Authenticate` checks `UsableAt(now)`), so a caller cannot
  tell expired from never existed. The list shows `expires_at` and the status
  `expired`.
- **Rotation.** `POST /api/v1/scim-tokens/{id}/rotate` (owner, step-up,
  audited `scim_token.rotated`, High) mints a replacement with the same name,
  for `expires_in_days` or, when omitted, the old token's lifetime, and
  returns its plaintext once (`Cache-Control: no-store`). The old token's
  expiry is brought forward to at most 24 hours from now
  (`ShortenExpiry`: only ever earlier, only while active, inside the tenant),
  so the identity provider can switch without a provisioning gap. A revoked,
  expired or other organization's token is 404. If the old token cannot be
  cut over, the new one is withdrawn and the rotation fails.
- **Existing tokens.** Tokens minted before expiry existed got
  `expires_at = migration time + 90 days`: provisioning keeps working while an
  owner rotates them. After that they stop; rotate (or mint and revoke)
  before then.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant D as Directory SCIM client
    box API /scim/v2
    participant AU as middleware.SCIMAuth
    participant FG as middleware.SCIMFeatureGate
    participant P as scim.ProvisioningService
    end
    participant T as TenantService
    participant DB as Postgres scim_tokens, users, tenant_members
    D->>AU: Authorization Bearer oct_scim_...
    AU->>DB: HMAC-SHA256 peppered hash (APP_ENCRYPTION_KEY), active, not expired
    AU-->>D: 401 invalid or revoked token, 403 organization suspended
    AU->>FG: tenant from the token into the context, last_used best effort
    FG-->>D: 403 feature unusable (leave-only mode still allows PUT, PATCH, DELETE on users), 503 limits unreadable
    alt POST /Users
        P->>DB: email domain DNS-verified by this tenant? else 400 invalidValue, nothing written
        P->>T: find or create passwordless account, AddMember role viewer (403 seat limit, 409 existing account outside a verified domain)
    else PATCH active false or true
        P->>T: SuspendMember or Reactivate
        T->>T: end IdP sessions of this tenant, drop caches, delete pending invitations, audit high
    else DELETE /Users/{id}
        P->>T: OffboardMember (revokes keys), account kept
    else Groups
        P->>DB: displayName or owner-configured mapping to role, owner never assigned
    end
    P-->>D: SCIM resource or error (404, 409, 400, 403)
```

## Mapping to the domain

- `id` is the OpenCTEM user id; every operation is scoped to the token's tenant
  via the user's **membership** in that tenant.
- **Create** (`POST /Users`): `userName`/`emails` → normalised lowercase email →
  find-or-create a passwordless local user (the same "invited, not yet logged
  in" state, so SSO/SAML can later claim it) → add an active membership
  (`role=viewer`, least privilege; a mapped group raises it). Idempotent: an existing active member returns `200`, a new
  membership `201`. An email that **already has an account** but is not yet a
  member is attached only when the organization has DNS-verified its domain;
  otherwise the response is `409 uniqueness` and the person must be invited.
  Attaching an existing account needs its owner's consent, the same rule as
  administrator-created accounts; without it any organization could enroll any
  person by email (and learn their user id).
- **New accounts need a verified domain.** SCIM creates a *global* account, so
  it does so only for an email on a domain the organization has DNS-verified
  (an SSO-purpose verified domain, the same proof administrator-created
  accounts and SSO just-in-time provisioning need). For any other domain the
  response is `400 invalidValue` ("the email domain is not a verified domain of
  this organization; verify the domain or invite the person") and nothing is
  written: no account, no membership. A domain verified by another organization
  does not count. Without the verified-domain service wired, SCIM creates and
  attaches no one (fail closed); it only reconciles people who are already
  members. We refuse rather than keep a tenant-local pending identity: a
  pending row would still reserve someone else's address, and refusing is the
  smallest rule with no state to clean up. People on other domains join by
  invitation, which needs their consent.
- **A provisioned account cannot capture a social sign-in.** A passwordless
  account is claimed by its owner's first Google, GitHub or Microsoft sign-in
  only when every organization it belongs to (active or suspended membership)
  has verified the email domain (`OAuthService.claimVouched`). An account that
  an organization provisioned without that proof (for example by SCIM before
  the rule above) is refused with "registered with a different login method",
  so the address's real owner never lands in that organization.
- **Deactivate** (`PATCH active:false`): suspends the membership via
  `TenantService.SuspendMember`, which ends the tenant's IdP-issued sessions,
  clears the permission and membership caches and cancels pending invitations;
  JWT routes re-check membership, so other sessions lose this organization at
  the next request. The global user record is retained (other tenants
  unaffected).
- **Delete** (`DELETE /Users/{id}`): `ProvisioningService.Deprovision` offboards
  the member (`TenantService.OffboardMember`, which also revokes their keys),
  or disables them pending an administrator's offboarding when they own work
  that needs a new owner. `204`; the account is kept.
- **Reactivate** (`PATCH active:true`): un-suspends the membership.
- `active` in any SCIM resource reflects the membership (suspended → `active:false`).

## Guarantees

- **Tenant isolation** — tenant comes from the bearer token, never the body; the
  user must be a member of that tenant or operations return SCIM `404`.
- **Audit** — membership changes flow through `TenantService` with a SCIM system
  audit context, so create/suspend/reactivate/role changes are logged. Every
  entry written during a SCIM request also carries the token that made it
  (`metadata.auth_method = scim_token`, `scim_token_id`, `scim_token_prefix`;
  `audit.WithSCIMTokenActor`, set by `SCIMAuth`). Role changes are severity High.
- **SCIM error envelope** — RFC-7644 `…:Error` with `status`/`scimType`;
  `PATCH` rejects unsupported paths with `400 invalidPath` rather than silently
  ignoring them.

## Code map

| Piece | Where |
|-------|-------|
| Token entity + repo iface | `pkg/domain/scimtoken/entity.go` |
| Token persistence | `internal/infra/postgres/scim_token_repository.go`, migrations `001146_baseline` (table), `003300_scim_tokens_expiry` |
| Token service (mint/rotate/revoke/authenticate) | `internal/app/scim/token_service.go` |
| Provisioning service | `internal/app/scim/provisioning.go` |
| Bearer-token middleware | `internal/infra/http/middleware/scim_auth.go` |
| SCIM handlers | `internal/infra/http/handler/scim_handler.go` |
| Token admin handler | `internal/infra/http/handler/scim_token_handler.go` |
| Routes | `internal/infra/http/routes/scim.go` |

## Groups → role mapping (Phase 9c)

`/scim/v2/Groups` (create/read/list/PUT/PATCH/DELETE) lets the IdP push groups
whose membership drives a user's **tenant role**:

- A group whose `displayName` (case-insensitive) is `member` or `viewer` maps
  its members to that role. Other groups (e.g. "Engineering", and also a group
  named "admin") are stored but don't affect roles until they are mapped.
- **Configurable mapping** — because real IdPs name groups arbitrarily (e.g.
  "Acme-OpenCTEM-Admins"), any group display name can be mapped to a role via
  `GET`/`PUT /api/v1/scim-tokens/group-mappings` (JWT admin, body
  `{"mappings": {"Acme-OpenCTEM-Admins": "admin"}}`), shown in the web app as
  the Group roles section of Settings > Directory sync (SCIM), where admin rows
  are locked for anyone but the owner. A mapping takes precedence
  over the name-match default; `owner` is rejected. Saving re-reconciles all
  current group members immediately, as the person who saved (so the owner-only
  rule for changing an administrator applies to them). Each save is audited
  (`scim.group_mappings_updated`, severity High, before/after per group).
- **The admin role is the owner's call** (owner-only rule for changing
  administrators, 23b S-H1):
  - adding, changing or removing a mapping **to `admin`** is owner only
    (`403` for an administrator; checked against the membership table inside
    the write transaction). Administrators keep managing member/viewer mappings;
  - each mapping records who set it and whether they were the owner
    (`configured_by`, `configured_by_owner`, migration `000911`). Only an
    owner-configured admin mapping grants admin. Mappings saved before
    `000911` are not owner-configured, so an existing admin mapping stops
    granting admin until the owner saves it again (nobody is demoted by the
    upgrade);
  - SCIM removes admin from someone only once the owner has configured at least
    one admin mapping. An administrator appointed by hand is never demoted by an
    identity-provider push.
- A user's **effective role** is the highest-privilege role-group they belong
  to (`admin` > `member` > `remediation_lead` > `remediator` > `viewer`);
  joining no role group changes nothing.
  `owner` is **never** assignable via SCIM, and the owner is never re-roled.
- Group membership is **authoritative** within those rules: adding a user to an
  owner-mapped admin group promotes them; removing them from the last
  role group that gave their role reverts to `viewer`; a role given by hand
  stays unless it is the same as the one the group gives. Every add/remove/replace/delete reconciles
  affected users' roles through `TenantService.UpdateMemberRole` (full audit +
  permission-cache invalidation).
- PATCH supports both **Okta** (member value-arrays) and **Azure AD**
  (`members[value eq "id"]` path filters) styles.
- **Rename keeps the members.** Okta renames with `replace` and no path
  (`{"id":..,"displayName":"New"}`), Entra ID with `path: displayName`. Both
  only rename; a replace without a path replaces the members only when its
  value has a `members` key (`[]` empties the group). The new name can change
  the members' role, so it is reconciled. A members replace with an id it
  cannot read is refused (`400 invalidValue`) instead of emptying the group.
- **Lists page with a cap.** `GET /scim/v2/Users` and `GET /scim/v2/Groups`
  take `startIndex` (1-based) and `count` (default 100, at most 200, the
  `filter.maxResults` of ServiceProviderConfig; a negative count is 0, RFC
  7644 §3.4.2.4); `totalResults` is the real total.
- **Group lookups.** `GET /scim/v2/Groups?filter=displayName eq "X"`
  (case-insensitive) or `externalId eq "X"` (exact) returns only the match,
  which is how an IdP finds an existing group before it creates one. Any other
  filter is `400 invalidFilter`, so a client never mistakes the full list for
  a match.

Code: `pkg/domain/scimgroup`, `internal/app/scim/groups.go`,
`internal/infra/postgres/scim_group_repository.go`,
`internal/infra/http/handler/scim_group_handler.go`, migration `000180`.
Verified end-to-end against real Postgres
(`tests/integration/scim_groups_test.go`).

## Related

- SAML 2.0 SP login: [saml-sso.md](saml-sso.md).
