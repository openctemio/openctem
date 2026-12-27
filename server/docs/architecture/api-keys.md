# Tenant API keys (`oct_`)

A tenant API key is a long-lived credential for automation and AI clients. It
is minted by a signed-in user in the UI (Settings, API keys) or with
`POST /api/v1/api-keys`, and the plaintext `oct_…` value is shown once.

A key works in two places:

| Where | What it can do |
|---|---|
| `POST /api/v1/mcp` | The read-only MCP server ([mcp-server.md](./mcp-server.md)). |
| Tenant REST routes (`/api/v1/assets`, `/api/v1/findings`, …) | **Read-only**: `GET`/`HEAD`, within the key's scopes. |

Sensor keys (`octs_…`, legacy `rda_…`; see [agent-identity.md](agent-identity.md#credential-formats)), SCIM tokens and the admin console
are separate credentials and are not covered here.

## Flow

```mermaid
sequenceDiagram
    autonumber
    actor U as Member
    participant C as Script or MCP client
    box API
    participant H as APIKeyHandler + apikey.Service
    participant M as APIKeyAuthMiddleware.OrJWT
    end
    participant DB as Postgres api_keys, tenant_members
    U->>H: POST /api/v1/api-keys (token-tenant chain, api-keys:write, requireStepUp, requireCredentialFactor)
    H->>H: expires_in_days 1-365 and within the org maximum, each scope a read permission the caller holds
    H->>DB: prefix (8 chars) + HMAC-SHA256 peppered with APP_ENCRYPTION_KEY
    H->>H: audit api_key.created synchronously, else revoke and fail
    H-->>U: oct_ key, once
    C->>M: Authorization Bearer oct_ or X-API-Key (both equal when both sent, never the query)
    M->>M: denied prefix (403), unsafe method (403 read-only)
    M->>DB: Authenticate - prefix + hash, active, not expired, user_id set, user an active member, last_used best effort
    M->>M: tenant from the key row, permissions = scopes held now, IsAdmin false, per-key token bucket (429)
    M-->>C: handler response, audit with auth_method api_key
```

## What a key carries

| Field | Meaning |
|---|---|
| `tenant_id` | The only tenant the key can act in. Taken from the key, never from the request. |
| `user_id` | The user who minted it. The key acts as this user. |
| `scopes` | Permissions, validated against `permission.AllPermissions()` and against the creator's own permissions when minted. |
| `rate_limit` | Requests per hour (0 = unlimited). |
| `expires_at`, `status` | Expiry and revocation. |
| `last_used_at`, `last_used_ip`, `use_count` | Updated on every authenticated request. `last_used_ip` is returned to owners and administrators only. |

Keys are read-only, so a key may carry **read scopes only** (`*:read`, `*:view`):
minting with any other scope answers 400 even for a caller who holds it, and the
console offers read scopes only.

Who sees which keys: owners and administrators list every key of the
organization; anyone else (`integrations:api_keys:read` without the admin
bypass) lists only the keys whose `user_id` is their own, and another user's
key reads as 404. Minting, revoking and deleting
need `integrations:api_keys:write` / `:delete`, which only owners and
administrators hold by default.

List fields and filters (`GET /api/v1/api-keys`):

- `status` is derived at read time: an `active` key whose `expires_at` has passed reads `expired`. The
  stored row is not rewritten. `?status=active` leaves such keys out and `?status=expired` includes
  them together with keys stored as expired.
- `owner_name` (the owner's name, or the e-mail when it has none) and `owner_kind` (`person` or
  `service`) come from the same query as the page (one join on the primary key, no call per key).
- `?owner=me` lists the caller's own keys; `?owner=service_accounts` lists keys owned by service
  accounts of the organization. Filters only narrow: a caller who sees only their own keys gets none
  for `service_accounts`. Any other value answers 400.

Storage: HMAC-SHA256 of the key with `APP_ENCRYPTION_KEY` as pepper (legacy
plain-SHA256 rows still match). Lookup is by hash, so the plaintext is never
compared.

## Using a key

```
GET /api/v1/findings?severity=critical
Authorization: Bearer oct_…
```

or `X-API-Key: oct_…`. Keys are never read from the query string. If both
headers are present they must carry the same key. A request that presents a
key is decided by the key alone: an invalid key is `401`, even if the request
also carries a session cookie.

## What the request may do

Every request re-checks the key. The permissions it gets are:

```
effective = key.scopes ∩ (what the key's user holds now)
```

An owner or admin holds everything, so their keys keep exactly their scopes;
anyone else's key loses a scope as soon as the user loses that permission.
A key is never an admin: the owner/admin bypass never applies, so a route the
key has no scope for is `403`.

### What the key sees

A key reads the assets of its owner's teams, the owner's direct grants and the
assets they own, never an administrator's full view. An administrator who is in
no team therefore gets a key that reads no asset and no finding of one. The
console says so before the key is made (`GET /api/v1/api-keys/reach`, the
caller's own number) and in the list (`visible_assets`, on active keys that
read). For a key of a service account the number is the account's
(`GET /api/v1/service-accounts/{id}/api-keys/reach`). Assets that the
inventory leaves out as out of scope are not in the number. A key that only
imports has none.

Every key expires: `expires_in_days` is required, 1 to the organization's
maximum (see "Maximum lifetime"). Keys minted before this rule without an
expiry keep working. A member
may revoke or delete only their own keys (someone else's key reads as `404`);
an owner or administrator may revoke or delete any key of the organization.

The key is refused (`401`) when it is unknown, revoked or expired, when its user
is no longer an active member of the tenant (suspended or removed), when the
user's account is not active, or when the user's permissions cannot be read.
All of these give the same response.

On the REST API a key also:

- is **read-only**. `POST`, `PUT`, `PATCH` and `DELETE` are `403 API keys are
  read-only`, whatever the scopes. See "Open decision" below.
- is refused (`403`) on these areas, whatever the scopes: `/api/v1/api-keys`,
  `/api/v1/scim-tokens`, `/api/v1/me`, `/api/v1/notifications`, `/api/v1/ws`,
  `/api/v1/platform`, `/api/v1/users`, `/api/v1/auth`, `/api/v1/admin`,
  `/api/v1/tenants`, `/api/v1/invitations`, `/api/v1/service-accounts`,
  `/api/v1/oauth`, `/api/v1/mcp-access`, `/api/v1/agent-work` (`apiKeyDeniedPrefixes`). A key can never mint, list or
  revoke keys, change a password or 2FA, or reach the admin console.
- runs the same chain as a session after authentication: the key's user is
  loaded (UserSync), active membership is re-checked, the organization's IP
  allowlist applies, and the read rate limit applies.
- is accepted only on the token-tenant chains (`buildTokenTenantMiddlewares`).
  Routes on other chains (`/tenants/{tenant}/…`, the global vulnerability
  catalog, `/users/…`) stay JWT-only.

Rate limiting: each key has one token bucket sized from `rate_limit`, shared by
MCP and REST (`429` when exhausted).

CSRF: a key is sent in a header a cross-site page cannot set, so a key request
needs no CSRF token. It is never marked cookie-authenticated, the session
cookie is not read, and since key requests are read-only there is no state
change for a forged request to cause.

Audit: an audit entry written during a key request records the key's user as
the actor and adds `auth_method=api_key`, `api_key_id` and `api_key_prefix` to
its metadata (`auditapp.WithAPIKeyActor`).

## Maximum lifetime

Settings follow the layered model: the platform sets a ceiling, an
organization may only tighten below it.

| Layer | Value | Where |
|---|---|---|
| Platform ceiling | 365 days (settings decision B14) | `tenant.APIKeyLifetimeCeilingDays`, also `apikey.MaxExpiresInDays` |
| Organization default | the ceiling, 365 days (90 days before 2026-12-17; blocking rules off by default, research note 549 U13) | `tenant.DefaultAPIKeyMaxLifetimeDays` |
| Organization maximum | 1 to the ceiling | settings section `api_keys.max_lifetime_days` |

- `GET /api/v1/organization/settings/api-keys` answers `{max_lifetime_days,
  default_max_lifetime_days, ceiling_days}` to anyone who reads or creates
  keys (`integrations:api_keys:read` or `:write`, or `settings:read`), so
  every key dialog (API keys, service accounts, MCP connection key) offers
  only allowed lifetimes.
- `PUT` (owner or administrator with `settings:write`) sets it. A shorter
  maximum applies at once. A longer one is a loosening: it needs a recent
  sign-in (asked by `TenantService.UpdateAPIKeySettings`, `403
  STEP_UP_REQUIRED`), is audited high (`tenant.api_key_policy_updated`,
  metadata `loosened`) and every owner and administrator gets an in-app
  notice.
- Create (`apikey.Service.Create`, every entry point including service
  account keys) refuses `expires_in_days` above the maximum with `400`; a
  maximum that cannot be read refuses (fail closed). There is no key
  rotation: a key is replaced by creating a new one, which the same rule
  covers.
- Existing keys keep their expiry. An active key minted for longer than the
  current maximum is answered with `exceeds_org_max: true` in the list and
  marked "Over the maximum" in Settings > API keys.
- A week before a key expires, the person who minted it (the creator of a
  service account key) gets one in-app notice
  (`APIKeyExpiryNoticeController`, hourly; `api_keys.expiry_notified_at`
  marks it with a compare-and-swap, so a notice is sent at most once). The
  sweep reads across organizations as a system job; each notice and mark is
  scoped to the key's organization.

## Code

| Piece | Where |
|---|---|
| Authentication, effective permissions | `internal/app/apikey/service.go` (`AuthenticateWithPermissions`) |
| Membership, account and holder checks | `internal/app/apikey/holder.go` |
| HTTP: MCP (`Handler`) and REST (`OrJWT`), denylist, rate limit | `internal/infra/http/middleware/apikey_auth.go` |
| Wiring into the token-tenant chains | `internal/infra/http/routes/routes.go` (`apiKeyOrJWT`) |
| Key user loaded for the chain | `internal/infra/http/middleware/user_sync.go` |
| Permission sync skipped for keys | `internal/infra/http/middleware/permission_sync.go` |

Tests: `internal/infra/http/routes/apikey_rest_db_test.go` (real routes and
database), `internal/infra/http/middleware/apikey_rest_auth_test.go`,
`tests/unit/apikey_service_test.go`, and
`tests/unit/apikey_route_policy_test.go`, which fails when a new route without
a permission gate is reachable by a key.

## Import-only keys (issue #4899)

A service account's key may carry the access `import` (column
`api_keys.access`, default `read`). It exists for unattended imports: a CI
job or a scheduled task running `openctem import` with `OPENCTEM_API_KEY`, or
any client sending `POST /api/v1/findings/imports`.

| Rule | How |
|---|---|
| Routes | `OrJWT` serves an import key only on `ImportKeyRouteAllowed`: `POST /api/v1/findings/imports` and `GET /api/v1/findings/imports/{id}/result`. Every other route, reads included, answers 403 "This key can only send imports"; the MCP endpoint refuses it too. `tests/unit/apikey_import_allowlist_test.go` walks every registered route. |
| Rights | fixed by the server: `findings:write`, `assets:write`, `assets:import`, `findings:read` (`apikey.ImportScopes`), narrowed at every request to what the service account still holds. The request sends no scopes. |
| Who mints | only an owner or administrator, only on `POST /api/v1/service-accounts/{id}/api-keys` with `access: "import"`; the service account must hold the import rights. `/api/v1/api-keys` refuses `access: "import"`. Step-up and a credential factor as for every key. |
| Lifetime | expiry required: the organization's maximum (default 90 days), at most a year. Revoked by deleting the key, removing the service account, or when the person who minted it loses `service_accounts:manage`. |
| Rate | default 300 requests per hour, at most 3600 (per key), plus the upload route's per-organization limit (6 per minute). |
| Limits | optional `import_asset_group_id` (findings land only on that group's assets; a group that is gone refuses the upload) and `import_format` (a format name or `mapping:<name>`; an upload without a format gets it, another format is 403). |
| Scope | without a group limit the upload imports like an unrestricted uploader (it may create assets); every host is still judged against the organization's scope (outside hosts are recorded as candidates, never scanned). Always partial coverage: `coverage=full` is refused, VEX never requests a false positive. |
| Tenant | from the key only, never from the request or the report. |
| Audit | the import record carries `api_key_id` and `api_key_name` (accept and worker paths); the worker re-reads the key, its access and its limits before importing. |

Code: `internal/app/apikey/import_access.go`, `internal/app/findingimport/import_key.go`,
`ImportKeyRouteAllowed` in `internal/infra/http/middleware/apikey_auth.go`.

## Open decision: general write access

Apart from import-only keys (above), keys are read-only on the REST API, and minting refuses a scope that is not a
read scope (`permission.IsReadScope`, "API keys are read-only"). Keys minted
before that check may still carry write scopes; they are never honoured,
because `OrJWT` refuses every unsafe method for a key. Allowing writes needs a
design decision: either a
per-key "allow writes" flag set at mint time, or honouring write scopes only
for keys minted after the change. The denylist and the CSRF reasoning above
already hold for writes; the read-only check in `OrJWT` is the one switch.
