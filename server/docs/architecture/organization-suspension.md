# Organization suspension and account block

A platform administrator can cut an organization or one account off the
platform at once, without deleting anything: the kill switches for abuse,
non-payment or a legal hold. Both are console actions (Console >
Organizations, Console > Users).

| | Suspend an organization | Block an account |
|---|---|---|
| Stored as | `tenants.status = 'suspended'` + `suspended_at/_by/_reason` | `users.status = 'suspended'` + `blocked_at/_by/_reason` |
| Effect | every credential of the organization is refused; its scheduled work is skipped | the account cannot sign in anywhere; its sessions end; its API keys and MCP tokens stop working |
| Data | kept | kept |
| Who | ops_admin or super_admin, console step-up (`stepUp`: an authenticator code within the 5-minute window), reason | same |
| Audit | critical admin audit row (with the reason) and an entry in the organization's own log (without the reason) | critical admin audit row (with the reason) |
| Undo | lift: everything works again as before | unblock: the account may sign in again (sessions stay ended) |

The platform's own system organization and platform administrator accounts
cannot be suspended or blocked.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Platform console
    box API
    participant H as AdminSuspensionHandler
    participant SV as suspension.Service
    participant G as suspension gate (fail closed)
    end
    participant DB as Postgres tenants
    participant X as Any credential of the organization
    C->>H: POST /api/v1/admin/tenants/{tenantId}/suspend {reason 10-500} (fresh code, ops_admin+)
    H->>SV: change - system organization 409
    SV->>DB: UPDATE tenants SET status suspended WHERE status = active (else 409 already suspended)
    SV->>SV: status cache overwritten, WebSocket connections revoked
    SV->>SV: audit organization.suspended (admin, critical, reason) + tenant.suspended (tenant log)
    X->>G: JWT, refresh, API key, MCP token, sensor, SCIM, CI, webhook
    G->>DB: status (cached at most 60 s, overwritten on change)
    alt suspended or pending_deletion
        G-->>X: 403 ORGANIZATION_SUSPENDED
    else unreadable
        G-->>X: 503 try again shortly
    else active
        G-->>X: request continues
    end
```

An organization in `pending_deletion` cannot be suspended: the conditional
update finds no `active` row and the answer is the misleading "already
suspended" (`organization_status_repository.go`).

## Threat model

- **A member of a suspended organization keeps a credential** (a session
  token, a refresh token, an API key, an MCP token, a sensor key, a SCIM
  token, a CI run token, a webhook secret). Every one of them reaches the
  organization through one decision, the access gate, so none outlives the
  suspension by more than the next request.
- **Replicas disagree.** The gate reads a shared Redis cache that the
  suspension service overwrites on every change; the cached value lives at
  most 60 seconds, so even a failed cache write is bounded. Without Redis the
  gate reads the database on every check.
- **The status cannot be read** (database down). The gate fails closed: the
  request is refused (503 on the HTTP edge), never admitted.
- **Status probing.** The gate runs after the credential is verified: an
  unauthenticated caller, a bad webhook signature or an unverified CI token
  learns nothing about an organization's status. Members see only the fixed
  message (`tenant.MessageOrganizationSuspended`: ask an owner; an owner asks
  support); the reason is
  for platform administrators.
- **A stale save lifts a block.** The user repository's `Update` keeps
  `status = 'suspended'` whatever the entity says (a sign-in stamp or profile
  edit loaded before the block cannot undo it); only the console's unblock
  (`PlatformUserDirectory.SetBlocked`) sets the account active again.
- **Abuse of the switch itself.** ops_admin+ only, an authenticator code
  within the 5-minute console step-up window (route `stepUp`), a reason, a critical audit row. Lifting has the same gates.

## The access gate

`tenant.AccessGate` (`internal/app/suspension.Gate`) answers one question —
may this organization be reached — and every credential path asks it once it
knows the organization:

| Credential | Check |
|---|---|
| Session token, JWT-tenant routes, WebSocket upgrade | `middleware.RequireActiveOrganization`, right after authentication in `buildBaseMiddlewares` |
| Session token on `/api/v1/tenants/{tenant}/...` | `middleware.RequireActiveOrganizationParam`, after the membership check |
| Token mint (`/auth/token`) and refresh | `AuthService.organizationOpen`, before the refresh token is spent, so the member can still open another organization; a backstop in `generateTenantScopedAccessToken` covers every mint path |
| Accepting an invitation | `TenantService.acceptInvitation` asks the gate before anything changes: a suspended organization takes no new member (403 `ORGANIZATION_SUSPENDED`, the invitation stays pending). `/invitations/accept-with-refresh` mints the access token before it spends the refresh token, so a refusal there keeps the session |
| `oct_` API key | the middleware, and `apikey.NewMembershipChecker` |
| MCP OAuth token | `apikey.NewMembershipChecker` on every MCP request |
| Sensor key, multi-key store, signed requests, mTLS | `SensorService.organizationOpen`, after the sensor's own status |
| SCIM token | `scim.TokenService.Authenticate` (403 to the IdP) |
| CI token exchange, CI run token | `cirun.Service.Exchange` (after the workload token verified) and `Authenticate` |
| Inbound Jira and GitHub webhooks | the handlers, after the signature verified |

The GitHub App installation webhook is platform-level: it carries only
installation lifecycle events and is not gated.

At sign-in, a membership of a suspended organization is listed with the
suspended memberships and `organization_suspended: true`, so the web app
shows the message instead of opening the organization.

Open WebSocket connections of a suspended organization close at once, on
every API instance (`websocket.Hub.RevokeOrganization`, revocation reason
`organization_suspended`).

## Scheduled work

A suspended organization's scheduled work is skipped, not deleted:

- the tenant sweeps that iterate `ListActiveTenantIDs` (asset lifecycle,
  finding lifecycle, graph enrichment, threat-model refresh, certificate
  monitoring, EASM digest and DNS checks, audit chain verification);
- due scheduled scans, due report schedules, automatic retests, DefectDojo
  syncs;
- command claims: neither the organization's own sensors (refused at
  authentication) nor shared sensors claim its commands.
- the sensor-health controller: the organization's sensors are refused at
  authentication, so it does not judge their silence (no step to late, stale
  or offline, no `sensor.disconnected` entry); it watches them again once the
  suspension is lifted. Shared sensors are always watched.

After the suspension is lifted (`tenants.active_since`), a scheduled scan that is
less than one interval late runs on the next tick; older occurrences are recorded
as missed.

## Account block

Block sets `users.status = 'suspended'`, which the sign-in and every
per-request account check already refuse (session tokens through `UserSync`,
API keys and MCP tokens through the membership checker), then ends every
session of the account (refresh tokens and permission caches go with them).

## Operating it

The runbook is in `docs/operations/suspension.md`.

## Tests

- `internal/app/suspension`: gate (cache, fail closed, positive status
  check), service (reason, system organization, conflicts, critical audit,
  cache overwrite, sockets).
- `internal/infra/postgres/organization_suspension_db_test.go`: store, the
  scheduled-work queries (and `sensor_liveness_suspended_db_test.go` for the
  sensor-health controller), sign-in membership lists, block that a stale save
  cannot lift.
- `internal/infra/http/routes/organization_suspension_db_test.go`: session
  token and API key refused and restored over the real route registration,
  another organization of the same member unaffected, the MCP / API key
  membership check, a blocked account's session and key.
- `internal/app/sensor/organization_suspension_db_test.go`: sensor key.
- `tests/unit/auth_organization_suspension_test.go`: token exchange and
  refresh refused without spending the refresh token.
- SCIM, CI run token, Jira and GitHub webhooks, the middleware and the
  WebSocket revocation: unit tests next to each.
