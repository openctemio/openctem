# Step-up re-authentication

A signed-in session is enough for everyday work. A few actions can hand an
attacker the organization if the session is stolen (a copied cookie, an
unlocked laptop): minting a long-lived credential, changing who can sign in,
deleting the organization, removing a person and their data. For those the API
asks the user to prove their identity again, recently, in the same session.

Decision B7 (password or TOTP; SSO users re-authenticate at their identity
provider). How often each kind of action asks is the organization's
**re-verification policy** (below). Owner decision 2026-12-12: only a small
core of actions always asks (the critical tier, once per 10 minutes unless the
organization chose every time); every other action behind step-up is
sensitive and asks only when the organization turns that tier on. For a new
organization, and for one without a saved policy, the sensitive tier is off.

## Re-verification policy

Every action behind step-up belongs to one **tier**. Each organization sets,
per tier, how often its people must confirm their identity again
(Settings > Security > Authentication, card "Re-verification"; stored as
`settings.security.step_up`, package `pkg/domain/stepup`).

| Tier | Actions | Allowed rules | New organization | Organization without a saved policy |
|---|---|---|---|---|
| Critical (the core) | Routes: deleting the organization; starting or accepting an ownership transfer; accepting an owner invitation; the security settings (`PATCH …/settings/security`: two-factor requirement, SSO enforcement, IP allowlist, allowed domains, this policy); approving an SSO change; a domain's sign-up policy; SCIM group mappings; resetting another member's two-factor; offboarding a member; erasing a member's personal data; deleting one's own account; revealing a stored secret (`…/reveal`); creating an API key (personal or service account), a SCIM token or rotating one; trust between organizations and support access grants; every proxy pool change that moves scan traffic (create, update and the organization default, endpoints and credentials, a sensor's network path, delete). Service checks: making someone an administrator or owner or giving a privileged role, privileged team changes and the security pool group, renaming the slug, a longer API key lifetime, re-opening an external member's access, a full-data MCP consent, finding sign-offs whose approval policy asks for re-verification, a bulk dismissal over its threshold | `every_time`, or `once_per_window` 10m. **Never off** (platform floor). | once per 10 minutes | once per 10 minutes |
| Sensitive | Everything else behind step-up. Moved from critical on 2026-12-12: invitations and created users, member, team and role changes, role definitions, integrations and their secrets, sensors and enrollment tokens, the secret store and tool source keys, content sources, storage config, CI settings, trust configs and SCM connections, MCP consent and clients, scope and exclusion approvals, intrusive settings, scan, retest and exploration approvals, emergency run, deleting a pentest secret, audit export, deleting a service account or a key, leaving an organization; and their service checks (scope approvals and the provider hold, widening a sensor grant or applying a suggested one, allowing bearer keys or self-binding, a sensor Impact option). Sensitive before: governance settings (risk scoring, modules, priority rules, lifecycles, retest, scope, finding-approval, CI baselines and overrides, emerging-threat, content, programs, AI agents and AI auto-triage), loosening lifecycle, cycle, EASM, closure, pentest, reconciliation and shared-sensor settings, approving false-positive, accepted-risk, severity and suppression requests, finding delete, closing two or more findings (bulk status, by-filter, Ready to close, full-coverage import) | `every_time`, `once_per_window` (10m, 1h, 4h, 8h, session), `off` | off | off |
| Routine | One finding's close: `PATCH /findings/{id}/status` to a closing status, bulk status with one id, one Ready-to-close confirm | the same | off | off |

An organization that saved a policy keeps exactly what it saved: the
defaults apply only when nothing is stored (`stepup.Effective`). On the
upgrade that brought this decision, the organizations that change are those
that never saved a policy (they read the new default) and those still on the
default they were created with (critical 10 minutes, sensitive 1 hour,
routine off) that never changed it, which a deliberate save always records
as a `tenant.step_up_policy_changed` audit entry: migration
`step_up_creation_default_sensitive_off` sets their stored sensitive rule to
off and leaves critical and routine as stored. Every other stored policy,
and any organization with such an audit entry, is untouched. The migration
writes no audit entry (the audit log is a hash chain) and its down changes
nothing. A stored sensitive rule that is not valid reads as once per 10
minutes, never as off.
The full route lists, core and moved, are `stepUpCoreRoutes` and
`stepUpMovedToSensitive` in `tests/unit/step_up_core_routes_test.go`.

- **`once_per_window`**: one proof (sign-in or step-up) unlocks the tier's
  actions in that session for the window, counted from the proof. `session`
  accepts any proof of the session. One proof counts for every tier, each
  with its own window: a critical confirmation also opens the sensitive one.
- **`every_time`**: the action spends the session's latest proof, which must
  be at most 5 minutes old (`stepup.EveryTimeFreshness`). The spend is atomic
  (`SessionRepository.SpendRecentAuth`, column `sessions.step_up_spent_at`,
  migration `20261106030244`, which stores the spent proof's own timestamp);
  a second action needs a new proof. Gates that run in the same request (a
  route gate and a service gate) share one spend.
- **`off`**: a person in a session is not asked.
- **Interactive only**: critical and sensitive actions refuse credentials
  that cannot re-authenticate (API keys, MCP tokens: `STEP_UP_UNAVAILABLE`)
  whatever the rule, off included. Routine actions never refuse them.
- **Floor**: a critical rule other than every time or 10 minutes is refused
  (422 `STEP_UP_POLICY_BELOW_FLOOR`); a stored value below the floor is
  clamped on read (`stepup.Effective`).
- **Which organization**: the one the request acts in, from the authenticated
  context (the `/tenants/{tenant}` URL organization after its membership
  check, else the credential's), never the request body.
- **Changing it**: `PATCH /api/v1/tenants/{tenant}/settings/security` with
  `step_up` (owner only, critical step-up). Audited as
  `tenant.step_up_policy_changed` with the rules before and after (high when
  any tier asks less often); a looser policy also notifies the owners and
  administrators.
- **Audit of actions**: every audit row written in a request that passed a
  gate carries metadata `step_up` = `{tier, mode, window}` of the strictest
  rule applied, so "closed with routine off" is visible.
- The `403 STEP_UP_REQUIRED` details carry `tier`, `mode`, `window` and
  `window_seconds` (0 for every time and session); the web dialog tells the
  user how long the confirmation lasts.
- The critical core is a fixed list: `stepUpCoreRoutes` in
  `tests/unit/step_up_core_routes_test.go` must equal the routes mounted with
  `requireStepUp()`, so adding a route to the core is a reviewed decision.
  Any other route behind step-up uses `requireStepUpSensitive()`. A service
  gate checks a tier other than critical with
  `stepup.Require(ctx, gate, actorID, tier)`; `RequireRecentAuth` alone is
  critical.
- **`off` is still audited**: an action admitted with the tier off carries
  `step_up.mode = off` in its audit row.

## Model

- **Recent authentication** of a session = the later of its sign-in
  (`sessions.created_at`) and its last successful step-up
  (`sessions.step_up_at`, migration `001116`).
- A session created by the **organization's identity provider** (OIDC SSO or
  SAML: `auth_method` `sso`/`saml` with `idp_tenant_id`) does not count its
  creation. Its recent authentication is the provider's own: the id_token
  `auth_time` or the SAML `AuthnInstant`, stamped as `step_up_at` at sign-in
  when it is within the window. A provider that signs the user in silently
  from a session it remembers therefore opens no window. A global social
  sign-in (no `idp_tenant_id`) counts its creation, like a password.
- A gated route accepts the request while recent authentication is within
  the window of its tier's rule (above; without a saved policy: 10 minutes
  for the core, the sensitive and routine tiers off).
  The window is fixed from the moment of proof; using it does not extend it.
- The state lives on the server, on one session row. It is not a token claim
  or a client flag, so it cannot be replayed from another browser, another
  session of the same user, or by another user naming the session id.
- **A step-up stands where it was made.** While the account's authenticator
  counts only in some organizations
  ([two-factor](user-two-factor-authentication.md)), `sessions.step_up_at` is
  accepted only for the organization in `sessions.step_up_tenant_id`: the one
  the step-up acted on, or the provider's organization for a provider sign-in
  stamp. A step-up made outside any organization serves acts on the account
  only. Every reader and writer names the organization acted on (the request's,
  or the one set with `stepup.ActingOn`, as the MCP consent does); a test
  lists the callers. For other accounts the column is NULL and nothing changes.
  One exception: a person without a password, where the authenticator does not
  count, is asked to sign in again and nothing else, so a fresh sign-in at the
  session's own provider counts there (`step_up_by_provider`). A code or
  password given in another organization never does.
  When such a sign-in is followed by the account's own code in place (a new
  session), the sign-in's proof goes with it unchanged, spent or not.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant W as Web (shared dialog "Confirm it is you")
    box API
    participant G as middleware.RequireRecentAuth (requireStepUp, after the permission check)
    participant S as auth step-up service
    end
    participant DB as Postgres sessions
    participant I as Organization IdP
    W->>G: protected request (session from JWT)
    G->>DB: GREATEST(created_at, step_up_at), or step_up_at only for an idp_tenant session
    alt within 600 s
        G-->>W: handler runs
    else API key, no session
        G-->>W: 403 STEP_UP_UNAVAILABLE
    else stale
        G-->>W: 403 STEP_UP_REQUIRED, details.window_seconds 600
        W->>S: GET /api/v1/auth/step-up - method totp, password or fresh_sign_in
        alt totp or password
            W->>S: POST /api/v1/auth/step-up {totp or password} (stepUpRL 5/min, CSRF for cookie sessions)
            S->>S: TOTP only when enrolled (no password, no recovery code, replay refused)
            S-->>W: 403 STEP_UP_FAILED (lockout counter, audit auth.step_up_failed) or STEP_UP_CODE_USED
            S->>DB: step_up_at = now, audit auth.step_up
        else fresh_sign_in (SSO without TOTP)
            W->>I: authorize with prompt=login and max_age=0, or SAML ForceAuthn (reauth)
            I-->>S: auth_time or AuthnInstant at most 5 min old
            S->>DB: step_up_at = IdP time
        end
        W->>G: retry within the window
    end
```

## API

| Route | What it does |
|---|---|
| `GET /api/v1/auth/step-up` | `{method, valid_until?, window_seconds}`. `method` is `totp` (the account has an authenticator), `password` (local account without one) or `fresh_sign_in` (SSO account without an authenticator). |
| `POST /api/v1/auth/step-up` | Body `{"totp": "123456"}` or `{"password": "…"}`. On success stamps `step_up_at = now` on the calling session and returns `{valid_until, window_seconds}`. |

Proof rules (`AuthService.VerifyStepUp`, shared with sensor-pairing approval):

- An account with TOTP must give a current code. A password is not accepted,
  a recovery code is not accepted, and a code from an already used time step is
  refused (the same compare-and-set replay guard as sign-in).
- A local account without TOTP gives its password.
- An SSO account without TOTP has nothing the API can verify: the call answers
  `403 STEP_UP_UNAVAILABLE` and the user signs in again at the identity
  provider. This path never stamps the session, so a session cannot push its
  own window forward without a proof.

## Re-authentication at the identity provider

The web dialog's "Sign in again" opens
`/login?org=<organization>&reauth=1`. The session stays until the provider has
confirmed the person, then the new session replaces it; for SAML it ends when
the browser leaves for the provider. The sign-in then asks the provider to
authenticate the user again:

| Protocol | Request | Checked on the way back |
|---|---|---|
| OIDC (`GET /api/v1/auth/sso/{provider}/authorize?…&reauth=true`) | `prompt=login` and `max_age=0` (Google: `max_age=0`, and `claims` naming `auth_time`); the flag rides in the signed `state` | the id_token must carry `auth_time` no older than 5 minutes (2 minutes of skew); otherwise the sign-in is refused (`403 SSO_SIGN_IN_NOT_FRESH`) |
| SAML (`GET /api/v1/auth/saml/{connection}/login?reauth=1`) | `ForceAuthn="true"` in the AuthnRequest; the request-tracking cookie remembers it | the signed assertion's `AuthnInstant` must be no older than 5 minutes; otherwise the sign-in is refused |

The window itself never depends on the flag: it opens only from the
provider's signed authentication time (see Model). Entra ID includes
`auth_time` only when the app registration adds it as an optional claim
(`docs/how-to/configure-entraid.md`). Google includes it only for a published
and verified app with "Session age claims" on, and never asks the person to sign
in again: they sign out of Google first. The time a token was issued is not
used instead: a new token shows only that the browser is signed in there. A
person who signs in through Google alone, without `auth_time`, cannot confirm.

Errors:

| Status / code | When |
|---|---|
| `400` | No proof of the kind the account needs. |
| `403 STEP_UP_FAILED` | Wrong code (no step in the ±1 window matches) or wrong password. Audited (`auth.step_up_failed`, high). Counts towards the account lockout. |
| `403 STEP_UP_CODE_USED` | The code matches a time step that was already used (it signed the person in or confirmed an earlier action). Audited and counted like a wrong code; the web app says to wait for the next code. |
| `403` "Account is locked…" | The lockout from repeated failures (sign-in and step-up share the counter). |
| `403 STEP_UP_UNAVAILABLE` | SSO-only account, or the session is not an active session of the caller. |
| `429` | Per-IP bucket `step-up` (5/min, shared store across replicas). The limit runs after authentication so a refusal is audited for the person, at most once a minute per user. |
| `500` | The stored authenticator secret cannot be decrypted (encryption key changed or damaged row). Logged and audited; never reported as a wrong code and not counted towards the lockout. |

Every `auth.step_up_failed` event carries `metadata.reason`: `invalid_code`,
`replayed_code`, `invalid_password`, `account_locked`, `no_totp_factor`,
`decrypt_error` or `rate_limited`, with `method`. The typed code or password
is never recorded.

Success is audited as `auth.step_up` (medium) with the method and the window end.

The web dialog sends each code once: auto-submit on the sixth digit, the
Confirm button and Enter share one synchronous lock, and a code the server
already judged is not sent again in the same opening (a code that never got
an answer, after a network error, may be retried). A wrong code names the
host whose authenticator entry to use.

New authenticator entries are labeled with the product name and the host of
`APP_URL` (`OpenCTEM (app.example.com)`), so a person with accounts on two
installations can tell the entries apart. Existing entries and secrets are not
changed.

## Protecting a route

```go
// the critical core (listed in tests/unit/step_up_core_routes_test.go)
r.POST("/", h.Create, middleware.Require(permission.APIKeysWrite), requireStepUp(), requireCredentialFactor())
// any other route behind step-up
r.POST("/", h.Create, middleware.Require(permission.SensorsWrite), requireStepUpSensitive(), requireCredentialFactor())
```

`requireStepUp()` and `requireStepUpSensitive()` (routes package) wrap
`middleware.RequireStepUp(checker, policies, tier)`, which reads the
organization's rule for the tier. Mount them **after** the permission check,
so a caller without the permission is told so before being asked to
re-authenticate. They answer:

- `403 STEP_UP_REQUIRED` (`details.window_seconds`): the session is outside its
  window, or unknown, revoked, expired or another user's.
- `403 STEP_UP_UNAVAILABLE`: the request has no user session that can step up
  (an `oct_` API key, a token without a session id), or no checker is wired.
- `500`: the lookup failed. It fails closed.

A token from the external OIDC provider (`AUTH_PROVIDER=oidc`/`hybrid`) has no
platform session. Its recent authentication is the provider's signed
`auth_time` claim: the route admits it while `auth_time` is within the window,
answers `STEP_UP_REQUIRED` when it is older (the client signs in at the
provider again with `prompt=login` / `max_age=0` and sends the new token), and
`STEP_UP_UNAVAILABLE` when the token has no `auth_time`. A refreshed token
keeps its original `auth_time`, so refreshing never extends the window.

Add every new protected route to
`internal/infra/http/routes/step_up_routes_test.go`: `stepUpCoreRoutes`
(refused outside the 10-minute window whatever the policy) or
`stepUpSensitiveRoutes` (not asked without a saved policy, refused outside
the window once the organization sets one); an API key is refused on both.
A core route also goes in `stepUpCoreRoutes` of
`tests/unit/step_up_core_routes_test.go`, which pins the set against the
source.

Step-up follows the action, not the path. `stepUpServiceActions` in
`tests/unit/step_up_service_mapping_test.go` lists the service actions that
need it, each with its tier; the test maps each one to every user-plane route
whose handler reaches it (directly or through a service method) and fails
when one of those routes lacks a gate of that tier. A second route to the same action cannot skip
step-up. Offboarding has one route, `POST /api/v1/organization/members/{id}/offboard`;
the former `DELETE /api/v1/tenants/{tenant}/members/{id}` reached the same
offboarding without step-up and is removed.

## Protected routes

Tier "critical" is the core (always asked); "sensitive" asks only when the
organization turns the sensitive tier on, and an API key is refused either way.

| Route | Tier | Why |
|---|---|---|
| `POST /api/v1/api-keys`, `POST /api/v1/service-accounts/{id}/api-keys` | critical | A new key outlives the session. |
| `DELETE /api/v1/api-keys/{id}` | sensitive | Deleting a key hides it. Revoking stays one click. |
| `POST /api/v1/roles`, `PUT`/`DELETE /api/v1/roles/{id}`, `POST /api/v1/roles/{id}/template/apply` | sensitive | A role decides what its holders can do; creating, changing or deleting one changes access for everyone who holds it. |
| `POST /api/v1/roles/{id}/members/bulk`, `POST /api/v1/users/{id}/roles`, `PUT /api/v1/users/{id}/roles` | sensitive | Granting a role, to one person or many at once, gives access. Taking a role away (`DELETE /api/v1/users/{id}/roles/{role_id}`) only narrows access and stays one click. Each of these writes is audited (`role.created`, `role.updated`, `role.deleted`, `role.assigned`, `role.unassigned`, `user.roles_updated`). |
| `POST /api/v1/groups/{id}/roles`, `PUT /api/v1/groups/{id}/access`, `POST /api/v1/groups/{id}/access/upgrade` | sensitive | A team's roles reach every member of the team: binding a role or changing the team's access grants it to all of them. |
| `POST /api/v1/tenants/{tenant}/invitations`, `POST /api/v1/tenants/{tenant}/users`, `PATCH /api/v1/tenants/{tenant}/members/{id}` | sensitive | An invitation and a created user always carry roles, and a member's team role is a role: every path that grants a role needs step-up, whatever the role. |
| `POST /api/v1/scim-tokens`, `POST /api/v1/scim-tokens/{id}/rotate` | critical | A SCIM token creates, suspends and re-roles every member; a rotation hands out a new one. |
| `PUT /api/v1/scim-tokens/group-mappings` | critical | The mapping decides which role a directory group's members receive. |
| `POST /api/v1/integrations`, `POST /api/v1/integrations/notifications`, `PUT`/`DELETE /api/v1/integrations/{id}`, `POST /api/v1/integrations/{id}/disable`, `PUT /api/v1/integrations/{id}/notification` | sensitive | Connecting, repointing or removing an integration decides where data and credentials go. |
| `PATCH /api/v1/tenants/{tenant}/settings/security` | critical | MFA requirement, IP allowlist, allowed domains, SSO enforcement. |
| `PATCH /api/v1/tenants/{tenant}/settings/modules`, `POST …/settings/modules/reset`, `POST …/settings/modules/presets/{presetId}/apply` | sensitive | Turns features on or off for the whole organization: what it scans, which integrations and AI run, what it exposes. The validate and preview dry-runs change nothing and need no step-up. |
| `POST /api/v1/secret-store`, `PUT`/`DELETE /api/v1/secret-store/{id}`, `POST …/{id}/rotate` | sensitive | A stored secret authenticates the organization to an outside system (Git tokens, cloud keys); a stolen session must not plant, swap or remove one. |
| `PATCH /api/v1/tenants/{tenant}/settings/risk-scoring` | sensitive | Risk scoring settings: every asset's risk band and, through the ownership floor, finding priorities ([scoring versions](scoring-versions.md)). |
| `POST /api/v1/tenants/{tenant}/settings/sso/changes/{id}/approve` | critical | Installs who can sign in to the organization. |
| `DELETE /api/v1/tenants/{tenant}` | critical | Deletes the organization. |
| `DELETE /api/v1/organization/members/{id}/mfa` | critical | Removes a member's second factor. |
| `POST /api/v1/organization/members/{id}/offboard`, `.../erase` | critical | Removes a person's access; erases their personal data. Disabling (`POST /api/v1/tenants/{tenant}/members/{id}/suspend`) stays one click: it is reversible and keeps everything the member holds. |
| `POST /api/v1/tenants/{tenant}/members/{id}/reactivate` | sensitive | Gives a person's access and keys back, or approves a member who waits for approval. |
| `POST /api/v1/ci/gate-overrides` | sensitive | Break-glass past the CI security gate. |
| `POST /api/v1/integrations/{id}/jira-webhook/secret/rotate`, `PUT …/{id}/jira-webhook/secret`, `POST …/{id}/github-webhook/secret/rotate` | sensitive | Whoever holds the secret can forge inbound webhook events (issue sync, push events) for that integration. |
| `PUT /api/v1/integrations/{id}/ticket-sync` | sensitive | Lets ticket moves in Jira change findings (a claim, a start or a request, never a close). |
| `POST /api/v1/integrations/{id}/signing-secret/rotate` | sensitive | Whoever holds the outbound signing secret can forge deliveries the organization's receiver trusts (RFC-124). |
| `PUT /api/v1/integrations/ticket-routes` | sensitive | Decides which tracker project receives a finding's ticket and its content, like the routing of a connection ([ticket routing](ticket-routing.md)). |
| `POST /api/v1/integrations/{id}/coverage/reactivate` | sensitive | Resuming a paused Tenable.sc licence rotation lets the next batch remove data from the customer's Tenable.sc. |
| `POST /api/v1/integrations/{id}/scope/approve` | sensitive | From then on the names and addresses the connector syncs are added to scope, so scans may reach them. |
| `POST /api/v1/integrations/edge-links`, `POST …/edge-links/{id}/approve`, `POST …/edge-links/{id}/revoke` | sensitive | Pairing an edge sensor hands out link keys, approving pins a key whose pages become the organization's findings, revoking ends the link ([external attack-surface sync](external-asm-sync.md)). |
| `PATCH /api/v1/attachments/storage-config` | sensitive | Decides where evidence files are written and with which credentials. |
| `POST /api/v1/sensors`, `POST /api/v1/sensors/{id}/regenerate-key` | sensitive | Mints a persistent sensor key, a credential that outlives the session (the same reason as an API key). Revoking and disabling stay one click. |
| `DELETE /api/v1/sensors/{id}` | sensitive | Removes the sensor and its history; it cannot be undone. Revoking (`POST …/{id}/revoke`) cuts a sensor off at once without step-up, so an incident never waits on it. |
| `DELETE /api/v1/service-accounts/{id}` | sensitive | Ends every API key the service account holds, as deleting one of its keys (`DELETE …/{id}/api-keys/{key_id}`) does. |
| `GET /api/v1/audit-logs/export` | sensitive | The file holds every member's email and IP address for the filtered period. Reading the log in the app stays a plain read. |
| `POST /api/v1/oauth/requests/{id}/approve` | sensitive | Connects an application (MCP) for 90 days with the caller's permissions. A stolen session must not be able to mint it. Deny and the other consent steps stay one click. |
| `POST /api/v1/scan-approvals/{id}/approve` | sensitive | Lets a held scan send traffic to its targets, the same weight as approving a scope target. Reject and withdraw stay one click. |
| `POST /api/v1/pentest/campaigns/{id}/secrets/{secret_id}/reveal` | critical | Shows a campaign test credential in clear text (the same reason as the secret store and leaked credentials). |
| `DELETE /api/v1/pentest/campaigns/{id}/secrets/{secret_id}` | sensitive | Deletes a campaign test credential for good. |
| `POST /api/v1/priority-rules`, `PUT`/`DELETE /api/v1/priority-rules/{id}` | sensitive | A rule re-classes findings across the organization, down to the platform floors ([priority explainability](priority-explainability.md)). |
| `POST /api/v1/approvals/{id}/approve`, `POST /api/v1/approvals/batches/{id}/approve`, `POST /api/v1/findings/{id}/severity-requests/{request_id}/approve` | sensitive | Decisions that close or lower risk (false positive, accepted risk, severity change). Reject and cancel stay one click: they keep the finding as it is. |
| `DELETE /api/v1/findings/{id}` | sensitive | Removes a finding and its history. |
| `POST /api/v1/findings/bulk/status` when the target status is a closed one (or missing) | sensitive | A bulk close decides many findings at once. Moves between open states never prompt (`requireStepUpWhenClosing` reads the body status). |
| `POST /api/v1/credentials/{id}/reveal` | critical | Returns a leaked credential in plaintext; also audited (`credential.revealed`), and the response is not cached. |
| `PUT /api/v1/organization/settings/scan-governance/mode` (owner), `PUT …/scan-governance/rules`, `PATCH /api/v1/organization/settings/finding-approvals` | sensitive | Who must approve a scan or a finding decision. Lowering the scan approval mode (strict, on, off), loosening the rules (an enforcing rule removed, turned off, set to monitor or edited), or scheduling a lower false-positive or risk acceptance level (two people to one), second-look share or policy is audited critical and every owner and administrator is told (`TenantService.UpdateScanGovernanceSettings`, `UpdateFindingApprovalSettings`). |
| `POST /api/v1/findings/{id}/evidence-items/{item_id}/reveal` | critical | Returns a stored evidence secret in clear text. |
| `POST /api/v1/findings/{id}/hidden-text/reveal` | critical | Returns a value of a finding's written text in clear text. |
| `POST /api/v1/organization/settings/ai/masking/real-data`, `.../real-data/secrets` | critical | Lets unmasked finding data, or secret values, leave for the organization's own AI model. |
| `POST /api/v1/organization/settings/ai/masking/evidence` | critical | Lets what scanners recorded about findings leave for the AI model in use. |
| `POST /api/v1/me/ownership-invitations/{id}/accept`, `POST /api/v1/organization/ownership-transfer`, `…/approve` | critical | Makes the caller an owner, or starts handing the organization over. |
| `PUT /api/v1/organization/settings/domains/{domain_id}/signup-policy` | critical | Decides who may join and who must use SSO. |
| `DELETE /api/v1/me/account` | critical | Deletes one's own account. |
| `POST`/`PATCH`/`DELETE /api/v1/organization/trusts…`, `POST …/trusts/{id}/approve`, `POST /api/v1/organization/support-access/grants` | critical | Trusts another organization's members, or lets a platform support administrator in. |
| `POST /api/v1/organization/leave`, `POST /api/v1/me/memberships/{id}/leave` | sensitive | Leaving an organization. |

### Actions that need step-up only in some cases

The role routes above are sensitive; the role checks below stay in the
service, at the critical tier, so that giving someone an administrator,
owner or privileged role asks for a fresh proof on every path that reaches
it, even while the organization keeps the sensitive tier off.

Some routes need step-up only for one kind of change, which only the service
can tell. The service asks a `shared.RecentAuthGate` (wired at startup to
`middleware.RecentAuthGate`, which calls `middleware.CheckStepUp` for the
tier the service names: `RequireRecentAuth` is critical, `stepup.Require`
with `stepup.TierSensitive` is sensitive; each row below says which), and the handler answers its refusal with
`middleware.WriteStepUpError`, exactly like the middleware
(`403 STEP_UP_REQUIRED` with `window_seconds`, or `STEP_UP_UNAVAILABLE`), so
the web dialog appears and the request is retried. A service with no gate
wired refuses the change (`STEP_UP_UNAVAILABLE`) rather than making it
without the check; the AI settings loosenings below do so.

| Action | Where it is checked |
|---|---|
| Making someone an administrator or an owner: `POST /api/v1/users/{id}/roles`, `PUT /api/v1/users/{id}/roles`, `POST /api/v1/roles/{id}/members/bulk` with the admin or owner role, `POST/PATCH /api/v1/tenants/{tenant}/members…` with `admin`, an invitation or a created user with the admin role | critical: `RoleService.authorizeAdminPromotion`, `TenantService.authorizeAdminPromotion` (only when the user does not hold the role yet) |
| Giving a user a privileged custom role they do not hold (`permission.IsPrivilegedRole`: a role with full data access or a member-management, role-management, credential or similar permission) by a direct grant: `POST /api/v1/users/{id}/roles`, `PUT /api/v1/users/{id}/roles`, `POST /api/v1/roles/{id}/members/bulk` | critical: `RoleService.authorizePrivilegedGrant` (not asked of a system path, nor when the user already holds the role; the system admin and owner roles stay with `authorizeAdminPromotion`) |
| Editing a custom role so that it becomes privileged while at least one user holds it directly: `PATCH /api/v1/roles/{id}` (team-bound roles: `guardBoundRolePrivilege`, owner only) | critical: `RoleService.guardDirectRolePrivilege` |
| Adding, removing or extending a member of a team that carries a privileged role (`POST/DELETE/PATCH /api/v1/groups/{id}/members`): owner only (403 `TEAM_PRIVILEGED_OWNER_ONLY` otherwise), then step-up (403 `STEP_UP_REQUIRED`) | critical: `GroupService.requireOwnerStepUp` |
| Loosening an organization policy: `PUT /api/v1/tenants/{tenant}/settings/asset-lifecycle` (turning it on, a shorter stale threshold or grace period, running while an integration is unhealthy, fewer excluded source types), `PUT /api/v1/organization/settings/cycles` (coverage requirement off), `PUT /api/v1/easm/settings` (a monitor, enrichment or the digest off, a longer interval or reappear window, web screenshots on). Tightening never prompts. | sensitive: `TenantService.UpdateAssetLifecycleSettings`, `UpdateCycleSettings`, `UpdateEASMSettings` (`settings_loosening.go`); high-severity audit and an owner/admin notice |
| Renaming the organization's slug: `PATCH /api/v1/tenants/{tenant}` with a new `slug` | critical: `TenantService.UpdateTenant` |
| Allowing bearer-key sensors again: `PUT /api/v1/sensors/identity-policy` with `bearer_keys_allowed: true` while the organization requires key-bound identity | sensitive: `SensorService.SetBearerKeysAllowed` (requiring key-bound identity, and re-sending the current value, stay one click) |
| Applying sensor results without a job: `PUT /api/v1/sensors/result-policy` from `quarantine` to `warn`, or with `allow_advisory_evidence` newly on | sensitive: `ingest.Service.UpdateResultPolicy` (`sensorresult.Loosens`; holding results and re-sending the current policy stay one click; refused when no gate is wired) |
| Widening automatic AI triage: `PUT /api/v1/organization/settings/ai/auto-triage` turning it on, or adding a severity while it is on (more finding content goes to the AI provider without a person asking). Turning it off, fewer severities and the delay never prompt. | sensitive: `tenantai.Service.SaveAutoTriage` (`tenant.AutoTriageLoosened`); high-severity audit `ai_settings.auto_triage_updated` and an owner/admin notice |
| Loosening an AI use case or the AI autonomy limits: `PUT /api/v1/organization/settings/ai/use-cases/{use_case}` (auto-apply on, a higher data ceiling), `PUT /api/v1/organization/settings/ai/autonomy` (unpausing, a higher or no hourly/daily limit) | `tenantai.Service.SaveUseCase`, `SaveAutonomy` (`requireLooseningStepUp`, fail closed) |
| Raising the organization's maximum API key lifetime: `PUT /api/v1/organization/settings/api-keys` with a longer `max_lifetime_days` (a shorter one never prompts) | critical: `TenantService.UpdateAPIKeySettings`; high-severity audit `tenant.api_key_policy_updated` and an owner/admin notice |

The gate judges only the user making the request: a grant authorized
earlier and applied for someone else (an invitation accepted by the invitee,
SCIM, SSO just-in-time provisioning) is not asked again. Ownership transfer
(`POST /api/v1/organization/ownership-transfer` and `/approve`) is a separate
action behind `requireStepUp()` on its routes; so are
`POST /api/v1/organization/leave`, `DELETE /api/v1/me/account` and
`POST /api/v1/me/ownership-invitations/{id}/accept`.

Sensor pairing approval (`POST /api/v1/sensor-pairings/{id}/approve`, RFC-052)
checks a step-up proof inside the request body with the same
`VerifyStepUp`. An accepted code or password also opens the session's window
(`VerifySessionStepUp`), as `POST /auth/step-up` does with the same proof, so
allowing active scanning right after the approval does not ask again. Changing a sensor's grant (`PUT /api/v1/sensors/{id}/grant`)
asks for step-up only when the change widens the grant or promotes the
sensor: the grant service knows that, so the check runs there
(`handler.StepUpWideningApprover`, the sensitive tier, like applying a
suggested grant) and the answer is the same 403 `STEP_UP_REQUIRED`. Narrowing stays one click. Reads
and cosmetic changes never prompt.

Changing an account's sign-in methods (starting a social link, confirming a
pending link, unlinking: `POST /api/v1/me/sign-in-method-links/{provider}/start`,
`POST /api/v1/me/pending-sign-in-link/complete`,
`DELETE /api/v1/me/sign-in-methods/{id}`) is deliberately **not** behind the
window: each request carries its own proof (`step_up` in the body), checked by
`AuthService.VerifyLinkProof` with the same rules as `VerifyStepUp`, except
that an SSO-only account's fresh session is never enough (it must turn on
TOTP) and the proof never stamps the session. A recent sign-in or an open
window does not count. See
[linking social sign-in](social-login-linking.md#proof-at-the-moment-of-the-change).

The platform admin console has its own sessions: it already requires a fresh
authenticator code inside the request for the audit-chain rebaseline
(`console.step_up`); see `authorization-matrix.md` › Platform Admin Routes.

## Web

The API client turns `STEP_UP_REQUIRED` into one shared re-authentication
dialog (authenticator code or password; "sign in again" for SSO-only accounts),
calls `POST /auth/step-up`, and retries the original request once.

## Threat model

- **Asset:** organization configuration, credentials and data.
- **Actor:** someone holding a stolen session (cookie or bearer token) or a
  borrowed unlocked browser.
- **Blocked (the core, whatever the policy):** minting a persistent API or
  SCIM credential, opening the IP allowlist or turning MFA off, approving a
  hostile SSO change, deleting the organization, taking ownership, trusting
  another organization, offboarding or erasing members, revealing a stored
  secret, making someone an administrator or owner, rebaselining the audit
  chain (console) — unless the attacker also has the password or the
  authenticator, or uses the session within 10 minutes of the victim's own
  sign-in or step-up. API keys and MCP tokens are refused on every critical
  and sensitive action, off included.
- **Guessing:** wrong proofs count towards the account lockout and the per-IP
  bucket; TOTP codes are single use.
- **Cross-session / cross-user:** the stamp is keyed by session id and user id;
  a step-up in one session opens nothing in another, and a token naming
  another user's session is refused.
- **Silent federated sign-in:** an attacker at an unlocked browser whose
  identity provider session is still alive can sign in again without a
  password, but that session opens no window: only a recent, signed provider
  authentication (`auth_time`, `AuthnInstant`) does, and the re-sign-in asks
  the provider for one (`prompt=login`, `max_age=0`, `ForceAuthn`).
- **Organization choices:** with the sensitive tier off (the default) a
  stolen session can, without a proof, invite members and change
  non-privileged roles, connect or repoint integrations and sensors, change
  stored secrets, approve scope, scans and findings decisions, export the
  audit log and change governance, within the permissions of the session's
  owner; each action is audited with `step_up.mode = off`. Giving an
  administrator, owner or privileged role still asks (service checks above).
  An organization that wants these confirmed turns the sensitive tier on;
  owners are told when the policy is loosened. Routine off (the default)
  lets it close findings one at a time, as the per-finding status route
  always did. Critical actions keep the floor: they turn a stolen session
  into persistence or takeover.
- **Residual:** a stolen session used inside the victim's own window; a
  provider that ignores `prompt=login` yet reports a fresh `auth_time` is
  trusted (its signature is what we verify); a global social sign-in (Google,
  GitHub, Microsoft without an organization IdP) counts from its creation.

## Key files

- `internal/app/auth/stepup.go` (proof), `internal/app/auth/stepup_session.go` (window)
- `pkg/domain/stepup` (tiers, rules, floor, defaults, request state)
- `internal/infra/http/middleware/step_up.go` (`CheckStepUp`, `RequireStepUp`, `RecentAuthGate`)
- `internal/infra/http/handler/local_auth_stepup_handler.go`
- `internal/infra/postgres/session_repository.go` (`MarkStepUp`, `RecentAuthAt`)
- `internal/infra/http/routes/step_up_routes_test.go`, `step_up_db_test.go`

## Own approvals without a code

Four self-approvals (a finding decided alone, a suppression rule, a scope
entry, an exposure disposition) used to need a code typed into their dialog.
When the request sends no code the service now asks the gate for a recent
re-verification at `TierCritical`, exactly as the scan window override does:
`403 STEP_UP_REQUIRED` until the person confirmed with any factor they have,
then the same request succeeds. A code that is sent is still checked as a
code. The tier, the audit events and the refusals are unchanged; with no gate
wired a missing code is refused as before. The console's dialogs ask only for
a reason; the shared re-verification dialog does the rest.

Changing sign-in methods is not part of this, by design: every link or unlink
still needs a code (or the password) entered at that moment
([linking social sign-in](social-login-linking.md#proof-at-the-moment-of-the-change)).
