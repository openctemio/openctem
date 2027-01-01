# SSO Authentication (per-tenant)

> How OpenCTEM authenticates users against external identity providers, and how
> the **Microsoft Entra ID** login resolves its configuration: from the
> organization's own identity provider, configured in the admin console.
>
> **Setting up Entra ID as an operator?** See the step-by-step how-to:
> [`../how-to/configure-entraid.md`](../how-to/configure-entraid.md) (Azure app
> registration, `xms_edov`, verified domains, troubleshooting). This
> document is the design/rationale reference.

## Two distinct "Microsoft" login paths

These are independent — don't confuse them:

| Path | Code | Config source | Endpoint | Use |
|------|------|---------------|----------|-----|
| **Global Microsoft OAuth** | `internal/app/auth/oauth.go` | `OAUTH_MICROSOFT_*` env | `login.microsoftonline.com/common/…` | A generic "Sign in with Microsoft" social button, not tenant-scoped. |
| **Per-tenant Entra ID SSO** | `internal/app/auth/sso.go` | the organization's own provider record, configured in the console | `login.microsoftonline.com/{directory}/…` | Enterprise SSO into a specific org (slug), with auto-provisioning + domain restriction. |

This document covers the **SSO** path.

## Per-tenant SSO

Providers supported: `entra_id`, `okta`, `google_workspace`
(`pkg/domain/identityprovider`). Each tenant stores its own
`IdentityProvider` row (client id, encrypted client secret, directory/issuer,
scopes, allowed domains, auto-provision, default role).

Flow (`SSOService`):
1. `GET /api/v1/auth/sso/providers?org={slug}` → active providers for the org's
   login page.
2. `GET /api/v1/auth/sso/{provider}/authorize?org={slug}&redirect_uri=…` →
   builds the IdP authorize URL. The **state** is an opaque handle (24 random
   bytes) signed with HMAC-SHA256; the organization, provider, nonce, PKCE
   verifier, browser-binding hash and redirect URI live in a server-side record
   `sso_state:<sha256(handle)>` for 10 minutes, taken once at the callback.
3. `POST /api/v1/auth/sso/{provider}/callback` → validates state, exchanges the
   code for tokens, fetches userinfo, enforces the email-domain allow-list,
   finds/creates the user, auto-provisions tenant membership (if enabled), and
   issues an OpenCTEM session.

**Who SSO admits (RFC-025).** For an organization, SSO decides whether a person
is admitted. Someone who is not yet a member is provisioned just-in-time only
when the provider is active and auto-provisions, the email domain is a
DNS-verified domain of the organization (no verifier or a lookup error
refuses), the provider's allowed domains (if any) contain it, and the
organization's `Security.AllowedDomains` (if any) contains it. This is checked
before an account is created; a refused login gets a generic 403 and leaves no
account behind. It does not depend on the sign-up policy's mode (which still
governs the global social sign-in buttons). JIT members get the provider's
`default_role` (`viewer`, `remediator` or `member`, default **viewer**, set by the platform
administrator; `admin` is refused); only the display name is re-synced on later logins.

### Flow

```mermaid
sequenceDiagram
    autonumber
    participant W as Web sso-auth-actions and /auth/sso/callback route
    box API /api/v1/auth/sso
    participant S as SSOService
    participant R as State store (Redis, in-process without Redis)
    participant DB as Postgres
    end
    box Identity provider
    participant I as Entra ID, Okta or Google
    end
    W->>S: GET /{provider}/authorize?org&redirect_uri (loginRL)
    S->>S: redirect_uri exact match on AllowedRedirectURIs else 400 SSO_INVALID_REDIRECT
    S->>DB: tenant by slug, resolveProvider (the organization's own provider row), decrypt client secret
    S->>R: sso_state record - org, provider, nonce, PKCE verifier, sha256(binding), 10 min
    S-->>W: authorization_url, HMAC-signed state handle, browser_binding (no-store)
    W->>W: cookies sso_state, binding, sso_org, sso_redirect - HttpOnly, Lax, 600 s
    W->>I: authorize - response_type code, nonce, S256 challenge, openid
    I-->>W: code and state
    W->>S: POST /{provider}/callback {code, state, redirect_uri, browser_binding} (crossSite, loginRL)
    S->>R: consumeState - HMAC, GetDel (single use), binding constant-time, provider = path
    S->>I: token request with client_secret and code_verifier
    S->>S: verifyIDToken - JWKS, RS256 PS256 ES256, aud, azp, iss, nonce, 2 min leeway, Entra tid pin
    S->>DB: user_identities by (issuer, subject), adoptExistingUser, ensureTenantMembership (JIT gates)
    S->>DB: createSession(auth_method sso, idp_tenant, federated binding), refresh token, audit auth.login
    S-->>W: access_token, refresh_token, tenant, then HttpOnly cookies, or /login?error=code
```

Endpoints are fixed per provider type (`identityprovider.AuthEndpoints`,
`JWKSURL`); no discovery document is fetched for organization SSO. Roles are
never read from IdP claims or groups: a just-in-time member gets the
provider's `default_role`, and SCIM groups or administrators give more.
Identity-provider rows are per organization (`tenant_identity_providers`,
`saml_providers`); there is no installation-wide provider shared by several
organizations.

### Email-first sign-in

The sign-in page does not need `?org=`: once the typed email looks complete,
it asks `POST /api/v1/auth/discover {"email"}` (public, its own 20/min budget,
the email in the body). The answer always has the same two fields:

- `{"next":"sso","org":"<reference>"}` when the email's domain is claimed (DNS
  proof, exclusive; see below) by an organization that has an active SSO
  provider. The reference is opaque: the organization id and a 30-minute
  expiry, encrypted (AES-256-GCM, key derived from the session secret under its
  own label), never the slug, and different each time. A signed reference of a
  release before works until it expires. `GET /auth/sso/providers?org=` and
  `GET /auth/sso/{provider}/authorize?org=` accept it wherever a slug is
  accepted (`SSOService.ResolveOrg`); an altered or expired one matches no
  organization. The page then shows that organization's SSO buttons, exactly
  as `?org=` does. Neither names the organization: the public list
  carries only `Microsoft`, `Google` or `Okta`
  ([spec](../specs/organization-sign-in-labels.md)).
- `{"next":"password","org":""}` for everything else: an unclaimed, consumer
  or invalid domain, a claimed domain without SSO, a claim conflict, or any
  error. The same reads run for every domain.

It says nothing about the email itself (account or not); the organization is
shown only for a domain that organization proved it owns, which is what lets
its SSO speak for the domain. The lookup runs the same queries whether or not
the domain is claimed. The domain owner comes from
`domainverify.Service.OwnerOfDomain`.

### Rate limits of the sign-in routes

Each public sign-in surface has its own budget per client address, so one
surface never spends another's:

| Routes | Budget | Why |
|---|---|---|
| `POST /auth/login` (password) | 5 a minute | guesses a password; with the lockout and the CAPTCHA |
| `POST /auth/discover` | 20 a minute (the token budget) | runs before every sign-in |
| each federated step, counted on its own: `GET /auth/sso/providers`, `GET /auth/sso/{provider}/authorize`, `POST /auth/sso/{provider}/callback`, `POST /auth/oauth/{provider}/callback`, `GET /auth/saml/{connection}/login`, `POST /auth/saml/{connection}/acs` | 60 a minute | no step takes a password: a callback is decided by the single-use state and the IdP's signed answer, so the budget is sized for an office signing in from one address |
| `POST /auth/backchannel-logout` | 120 a minute | an IdP sends logouts for every organization from a few addresses; a refused logout leaves a disabled person signed in |
| `GET /auth/saml/{connection}/metadata` | the general API limit | the IdP fetches it; it is not a sign-in |

The budgets are shared by every API replica (Redis), with a per-replica
fallback when Redis is down.

### Domain claims are exclusive

A DNS-verified SSO domain is what lets an organization's IdP speak for the
people at that domain (JIT, SAML for existing members, the Google `hd` check).
The claim is therefore **one organization per domain, platform-wide**
(`domainverify.Service`, migration 001303):

- **Exclusive.** A second organization may add a domain another one holds (it
  stays `pending`), but verifying it answers 409 "verified by another
  organization". The response never names the holder. A partial unique index
  (`uq_verified_domains_sso_claim`: `domain` where `purpose='sso'`,
  `status='verified'`, not `claim_conflict`) closes the race of two
  verifications at once.
- **7-day dispute window.** When the holder's TXT record disappears, re-verify
  downgrades its row to `failed` and stamps `lapsed_at`. Another organization
  may verify only 7 days after that (`verifieddomain.ClaimDisputeWindow`), so
  a DNS outage or a hijacked record cannot move the claim at once; the holder
  restores its record and verifies again within the window. A former holder
  cannot take back a domain someone else now holds.
- **Promotion counts.** Turning a verified EASM domain into an SSO domain is a
  claim and passes the same check. EASM proof itself stays per organization
  and non-exclusive: it admits nobody.
- **Domains nobody can own** are refused when added (`pkg/emaildomain`):
  public suffixes from the Public Suffix List, including every name under a
  private-section suffix (`alice.github.io`, `x.vercel.app`); free consumer
  mailbox providers (a maintained list); and disposable-address services (the
  public-domain disposable-email-domains list, embedded at build time and
  refreshed with `server/scripts/update-disposable-domains.sh`).
- **Disputed domains.** Where two or more organizations had the same domain
  verified for SSO before claims became exclusive, migration 001303 flagged
  every such row `claim_conflict` and deleted none. A flagged domain proves no
  address for any of them: it admits nobody new, links no account, and does not
  count as the organization's proved domain. The admin console shows a "Claim
  conflict" badge; the platform administrator removes the wrong claim, and the
  next re-verify clears the flag on the one left.

Security: outbound calls use `httpsec.SafeHTTPClient` (refuses loopback/RFC1918/
link-local), Entra/Graph hosts are fixed strings, an email is required, and the
email domain is checked against the provider's allow-list.

## Who may configure SSO (platform administrator only)

Configuring an organization's SSO is a **platform-administrator** operation, not
a tenant one: SAML and OIDC federation is system-level configuration, not an
organization user's setting. An organization owner or admin cannot set up SSO
for their own organization.

A platform administrator is a normal user account that belongs to no
organization and is linked to an `admin_users` row (RFC-022). They sign in on
the same `/login` page with their password, then open the admin console with a
TOTP code. The console refuses a session created by SSO/SAML, so an
organization's identity provider can never authenticate an administrator.

### Per-organization SSO in the admin console (RFC-022 Phase 2)

The platform admin console configures SSO **per organization** under
`/api/v1/admin/tenants/{tenantId}/sso/*` (SAML, identity providers, verified
domains, enforcement), authenticated as the admin identity (console session or
API key). The former tenant-context `/api/v1/settings/{saml,identity-providers,verified-domains}`
routes and the `PLATFORM_ADMIN_EMAILS` flag were removed.

**SSO enforcement** (`sso_enforced`) moved with it. The organization owner can
still see it in `GET /tenants/{t}/settings` but can no longer change it: the
tenant PATCH returns 403, and the admin endpoint keeps the "a usable SSO path is
required" guard. The owner break-glass at login is unchanged. The
`sso_enabled` / `sso_provider` / `sso_config_url` security fields were removed:
they were written but never read by the login path.

### Changes wait for an owner of the organization (RFC-022 revision 8)

The platform administrator configures SSO, but cannot change who can sign in to
an organization that already has an owner. A SAML config save
(`PUT .../sso/saml`) or an identity-provider create/update
(`POST`/`PUT .../sso/identity-providers`) is stored as a pending change
(`sso_pending_changes`, 202) and every active owner is notified (in-app
`sso_change_pending`, plus email when SMTP is configured; never a secret). An
owner approves or rejects it under Settings › SSO approvals
(`/api/v1/tenants/{t}/settings/sso/changes/{id}/approve|reject`, owner only,
re-checked in the database); approval writes the live config and marks the
change approved in one transaction. Changes expire after 7 days; a newer
submission supersedes an older one, and turning its connection off at once or
removing it closes a waiting change (`closed_reason`). An organization with no active owner yet
(first-time setup) gets the change applied directly. Deleting a SAML config or
an identity provider, SSO enforcement and verified domains apply directly.
Code: `internal/app/auth/sso_change.go`, `internal/infra/postgres/sso_change_repository.go`,
`internal/infra/http/handler/sso_change_handler.go`.

Every change that takes effect (a connection added, changed, turned on or off, or
removed, directly or by an approval) tells every active owner in the app
(`sso_connection_changed`) and by mail, whoever made it. An owner's decision on a
proposed change is in the organization's audit log and in the platform's
(`organization.sso_change_approved`, `organization.sso_change_rejected`).
Code: `internal/app/auth/sso_connection_notice.go`.

### Who may set up an organization's sign-in

The platform setting `auth.organization_setup` says whether organization owners may
set up sign-in themselves (`internal/app/organizationsetup`). A new installation
starts with it on. An upgraded installation that has an organization keeps it off
until a platform administrator allows it or keeps it as it is
(`/api/v1/admin/settings/organization-setup`, permission
`platform.settings.signup.write`). An unreadable value counts as no. The owners'
own settings are planned; until they ship, the setting has no effect.
Spec: [organization-sign-in-setup](../specs/organization-sign-in-setup.md).

## The page before an address an organization entered

A connection whose address the organization entered itself does not send the
browser on at once. The person first sees the host and a Continue button
([spec](../specs/leaving-page.md)). Today only a platform
administrator sets addresses up, so no connection is marked and nobody sees the
page (`LeavingGate` in `internal/app/auth/leaving_page.go` has no origin).

| Sign-in | How the page comes first | How Continue goes on |
|---|---|---|
| OpenID Connect | `GET /auth/sso/{provider}/authorize` answers `leave` and starts nothing; the sign-in form shows the page | the web's server asks again with `confirmed=true` |
| SAML | `GET /auth/saml/{connection}/login` sends the browser to `/leave` | `POST` to the same address, refused from other sites |

Microsoft (`login.microsoftonline.com`) and Google (`accounts.google.com`) go on
at once. When the server cannot tell who entered an address, it shows the page.

The page never tells a stranger an organization's display name. It shows the
short name as the person typed it or the link held it, when that is the
connection's organization, and "An organization" otherwise. Only a browser that
completed a sign-in to the organization sees the display name.

A browser that signed in after the page skips it for 90 days. The cookie
`__Host-sso_left` holds up to 8 signed entries, each bound to the organization,
the connection, the address and the values that decide who can sign in through
it, so a changed address, client or certificate shows the page again. A second
signature in each entry proves only the organization, for the name. The key is
derived from `AUTH_JWT_SECRET` under its own label.

## Test sign-in

A platform administrator proves that an identity provider's values work before
saving them, with the connection off or a change waiting for an owner. Spec:
[identity-provider-sign-in](../specs/identity-provider-sign-in.md).

1. The console calls
   `POST /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests` with the
   values in the form (`platform.tenants.sso.write`, audited as
   `organization.idp_test`, no step-up because nothing changes). They follow
   the save rules. Without a client secret the stored one is used, only when the
   directory or organization address is the stored one. The answer holds a test
   id, a one-time token (10 minutes) and the address on the public origin to
   post it to, `/api/v1/auth/sso-test/{provider}`.
2. The console posts the token as the form field `token` into a popup, from its own
   empty form page (see the SAML test in [saml-sso.md](saml-sso.md)); it never
   goes in a URL. The gateway sends the path straight to the API, as it does for
   SAML. The API consumes the token, keeps a browser binding in an HttpOnly
   cookie of its own path, and redirects to the provider with the request a
   sign-in sends: same redirect address, PKCE S256, nonce, scopes.
3. The provider answers at the normal callback address of the app. A test's state
   starts with `test.`, so the app sends the browser on to
   `/api/v1/auth/sso-test/{provider}/callback` before it touches any sign-in
   cookie. The state is single use. The answer passes the checks of a sign-in
   (`redeemWithProvider`, shared code) and stops there: no session, user,
   membership or identity link. The browser gets a fixed page.
4. The console reads `GET .../identity-provider-tests/{test_id}`: `pending`,
   `passed` with the e-mail, its domain and whether the domain is verified, or
   `failed` with a reason from a fixed list. A refused test names nobody. Only the
   administrator who started it, in that organization, can read it; anything else
   is 404. Results expire after 30 minutes.

| Reason | Meaning |
|---|---|
| `provider_refused` | The provider answered with an error; the detail is a standard OAuth code or `other` |
| `client_refused` | Wrong client ID or client secret |
| `exchange_failed` | The code could not be redeemed (address unreachable, or refused) |
| `invalid_token` | A check of the id_token failed: `signature`, `issuer`, `audience`, `nonce`, `expired`, `missing` (no id_token), `malformed`, `other` |
| `email_unverified`, `no_email` | The provider does not vouch for the e-mail (`xms_edov` for Entra ID), or sent none |
| `profile_failed` | The userinfo endpoint refused |
| `domain_not_allowed` | The account's domain is not admitted |
| `other_browser` | The answer came from a browser that did not start the test |
| `internal` | The server could not run the check |

A real account signs in at the provider, so the provider's own log shows it. We know
of no lockout at a provider that a test counts against.

A sign-in state sent to the test endpoint is refused and stays usable; a test
state sent to the sign-in callback is refused. Records live in Redis when it is
configured, otherwise in process (single replica); the client secret in a record
is encrypted and the token and the state are stored as hashes. Code:
`internal/app/auth/sso_test_signin.go`,
`internal/infra/http/handler/sso_test_handler.go`.

## Entra ID directory by domain

An Entra ID provider is pinned to one directory by its GUID. In the console an
administrator may type a domain instead:
`POST /api/v1/admin/tenants/{tenantId}/sso/entra-directory` asks Microsoft's
public discovery document of that domain and returns the directory id, which the
person sees before saving. Only a plain DNS name is accepted, the host is fixed,
and the request goes through the outbound guard. A domain without one directory
is refused.

The GUID is what is saved, approved and checked at sign-in. The domain is kept
beside it (`directory_domain`) and is refused when it belongs to another
directory. The console looks it up again when the provider is opened and says so
when it now names another directory; the stored GUID never changes by itself. A
server without outbound access still takes the GUID.

## Client secret expiry

An OIDC provider ends a client secret on a day only it knows, so the
administrator enters that day with the secret (`client_secret_expires_on`,
optional). The `sso-secret-expiry` controller (every 6 h, one replica) tells the
owners of an organization with an active provider at 30, 7 and 1 days before and
once the day is over, in the app and by e-mail, once per level: the level sent
is kept in `client_secret_notice_days` and is reset when the secret or the day
changes. A new secret without a day clears the old day. The day never blocks a
sign-in. Code: `internal/app/auth/sso_secret_expiry.go`.

## Changing an identity provider's issuer

The client secret is sent to the issuer's token endpoint at every sign-in, so
an update that changes `issuer_url` (or the directory or organization in
`tenant_identifier`) is refused unless it carries a new client secret. The
check runs when the change is submitted and again when an approved change is
applied.

## Configuration resolution

`SSOService.resolveProvider(tenantID, provider)` returns the **effective**
config for a login: the organization's own *active* identity provider for that
type, with its client secret decrypted from the DB. If the organization has
none, the result is `ErrSSOProviderNotFound`.

The login provider list (`GetProvidersForTenant`) mirrors this: it lists only
the organization's own active providers. Providers are added per organization
in the admin console (Organizations, the organization, Sign-in / Single
sign-on tab). There is no platform-wide Entra ID sign-in and no environment
variable for it.

## Layering

| Layer | File |
|-------|------|
| Service | `internal/app/auth/sso.go` (`resolveProvider`, `envProvider`) |
| Config | `internal/config/config.go` (`EntraSSOConfig`) |
| Domain | `pkg/domain/identityprovider/entity.go` (providers, `AuthEndpoints`) |
| Handler/routes | `internal/infra/http/handler/sso_handler.go`, `routes/auth.go` |
| Token verification | `pkg/oidc` (`verify.go` core, `jwks.go` key cache, `issuers.go` provider issuer rules); see below |

## ID-token validation (shipped)

Every tenant OIDC provider (Entra ID, Okta, Google Workspace) must return an
`id_token` in the token-exchange response, and the callback verifies it before
completing login (`SSOService.verifyIDToken` → `oidc.Client.VerifyIDToken`):

- **Signature** — verified against the provider's JWKS (`Provider.JWKSURL`)
  by the shared core (see "One verifier, separate trust" below). Only
  **RS256, PS256 or ES256** are accepted (`oidc.IdentityTokenAlgorithms`), with
  the key type matching, never HMAC (a leaked client secret could mint tokens)
  or `none`. The same list applies to OIDC back-channel logout tokens and to the
  platform's Microsoft and Google sign-in. CI workload tokens keep the shared
  list, which also has RS384/RS512 (`TokenPolicy.Algorithms` can only narrow it).
- **Audience** — must contain our `client_id`; `azp`, when present (required
  with several audiences), must be our `client_id`.
- **Expiry** — `exp`, `iat` and `sub` required; `exp`/`nbf`/`iat` enforced with
  2-minute leeway.
- **Nonce** — must equal the nonce embedded in the signed `state` at authorize
  time (constant-time compare); binds the token to this flow.
- **Redirect URI** — the state record keeps the authorize request's
  `redirect_uri`; a callback presenting another one is refused before the
  code is redeemed.
- **Issuer** — provider-specific. For Entra the issuer must be
  `https://login.microsoftonline.com/{tid}/v2.0` consistent with the token's
  `tid` claim, and `tid` must equal the configured directory. An
  organization's own Entra provider must name its directory by GUID: an
  empty value, `common`, `organizations`, `consumers` or a domain name is
  refused when the provider is saved, and a stored provider with such a value
  is not offered on the sign-in page and refuses sign-in
  (`ErrSSOProviderMisconfigured`, answered as "SSO provider not configured").
  For Okta the issuer
  must be the configured org's default authorization server
  (`{org}/oauth2/default`); for Google it must be `https://accounts.google.com`
  (or `accounts.google.com`).

The check is **fail-closed**, and so is its absence: a token response without
an `id_token`, or a provider with no signing keys (an Okta provider without its
org URL), refuses the login with `ErrSSOInvalidIDToken`. The account's federated
identity (issuer, subject) and the back-channel-logout session binding come only
from the verified `id_token`.

The `openid` scope is therefore required:

- creating or updating a provider with a non-empty scope list that lacks
  `openid` is rejected with `scopes must include "openid"`; an empty list means
  the defaults, which include it;
- a provider saved before this rule (scopes without `openid`) keeps working:
  the authorize request adds `openid` in front of its saved scopes.

For Okta and Google the email still comes from the userinfo endpoint (with its
`email_verified` claim); for Entra it comes from the verified `id_token`.

**Platform social sign-in.** "Sign in with Microsoft" and "Sign in with Google"
also require a verified `id_token` (code flow, delivered server to server, so
there is no nonce). For Google the account's subject and verified email come
from the `id_token`, checked against Google's JWKS, our client id and Google's
issuer. The userinfo API only supplies the display name and picture, and it must
describe the same `sub`. A Google login without an `id_token` (the `openid` scope
was removed from `OAUTH_GOOGLE_SCOPES`) is refused. GitHub has no `id_token`;
its identity comes from its API as before.

**Where the providers are configured.** The console is the primary place:
Settings > Social login (`auth.social_login`) holds, per provider, the client
ID, the client secret (encrypted at rest with `APP_ENCRYPTION_KEY`, write-only,
shown only as set or not set), the scopes and the switch "Offer on the sign-in
page". The page shows the exact redirect URI to register
(`<APP_URL>/auth/callback/<provider>`, the address the web app sends) and, for
Google, the authorized JavaScript origin, and "Test configuration" asks the
provider's fixed token endpoint (through the SSRF-safe client) whether it
accepts the client, with a code that cannot be valid. A change needs a super
admin, a fresh confirmation and a reason, is audited critical without the
secret and is told to every administrator. The OAuth service reads the
provider in force on every authorize and callback, so a change applies without
a restart; other replicas see it within the console setting cache time (15 s).
The environment is an override: while `OAUTH_<PROVIDER>_CLIENT_SECRET` is set
(a variable or the kit's secret file), that provider uses the environment
values and the console shows "Set by the server environment", read-only.
`OAUTH_ENABLED=false` stays a server-side kill switch for all providers.
`OAUTH_STATE_SECRET` stays a bootstrap secret: unset, the server derives it from
its session secret, so a console change cannot weaken the CSRF binding of a
login. Internal code that needs the stored client (for example organization
connections pinned to the platform client) reads it through
`platformsociallogin.Service.Credentials`, never through an API.

### Google Workspace: the `hd` claim

A Google Workspace login must come from an account of the organization's
Workspace. The callback reads the verified `id_token` `hd` (hosted domain)
claim, which Google sends only for accounts of a Workspace or Cloud
organization, and refuses the login with `ErrSSODomainNotAllowed` (no user,
membership or session written) when:

- `hd` is missing: a consumer Google account, even one registered with a
  company address such as `alice@acme.com` (its `email_verified` is true);
- the provider narrows domains (`allowed_domains`) and `hd` is not on the list;
- the provider has no domain list and `hd` is not DNS-verified for the
  organization (no verifier wired, or a lookup error, also refuses).

The `hd` authorize parameter is only a hint for Google's account chooser; it
is never the check. Existing members are held to the same rule as JIT
newcomers, so a consumer account with a member's address cannot sign in as
that member.

## One verifier, separate trust

Every signed token the API accepts from an identity provider is verified by
one core, `pkg/oidc` (`Client.VerifyJWT`). The flows add only what is specific
to them:

| Flow | Entry point | Adds on top of the core |
|---|---|---|
| Tenant SSO sign-in (Entra ID, Okta, Google Workspace) | `SSOService.verifyIDToken` → `VerifyIDToken` | nonce, `client_id` audience, `azp`, provider issuer rule (`EntraIssuer`: `iss` must match `tid`, a configured directory is pinned; `OktaIssuer`; `GoogleIssuer`) |
| Global "Sign in with Microsoft" | `OAuthService.getMicrosoftUserInfo` → `VerifyIDToken` | `EntraIssuer("common")`, no nonce (confidential code flow), then `xms_edov` |
| Platform administrators' identity provider | `adminconsole` → `VerifyIDToken` | discovered issuer, nonce, `client_id` |
| OIDC back-channel logout | `SSOService.verifyLogoutToken` → `VerifyJWT` | audience one of the provider's client ids, `events`, no nonce, recent `iat` |
| External OIDC provider access tokens (`AUTH_PROVIDER=oidc`/`hybrid`) | `keycloak.Validator.ValidateToken` → `VerifyJWT` | realm issuer (`{base}/realms/{realm}`), audience: `KEYCLOAK_CLIENT_ID` in `aud` or equal to `azp` when set; realm and tenant roles read from the verified claims; JWKS warmed on `KEYCLOAK_JWKS_REFRESH_INTERVAL` |
| CI workload tokens | `cirun.Service.verify` → `VerifyWorkloadToken` | discovered JWKS on the issuer's host, lifetime ≤ 24h, `sub` and `jti` (replay is refused by `ClaimJTI`) |

The core does, for every flow:

- **Size cap** — a token over 32 KiB is refused before parsing.
- **Algorithms** — RS256, RS384, RS512, PS256, ES256 only. HMAC and `none` are
  never accepted, and the JWKS key's type must match the algorithm, so a
  provider's RSA public key can never be replayed as an HMAC secret.
- **Keys** — fetched from the flow's JWKS URI through the URL guard
  (`httpsec.ValidateURL`, then the SSRF-safe dialer), at most 1 MiB. RSA keys
  under 2048 bits, curves other than P-256 and non-signing keys are dropped.
  Keys are cached per URI for an hour. An unknown `kid` or an expired cache
  fetches again at most once per 30 seconds per URI, with concurrent callers
  waiting for the fetch in flight, so a flood of made-up `kid`s costs one
  fetch. When the provider cannot be reached, keys fetched in the last 24
  hours still verify the `kid`s they hold.
- **Claims** — `iss` and `aud` checked unless the flow explicitly takes them
  over (both must then be checked by the flow), `exp` required (optional only
  for logout tokens), `nbf` and `iat` not in the future, all with the flow's
  leeway.

Trust stays separate. The core never decides which issuer to believe: tenant
SSO trusts the organization's identity provider records, the console trusts
the platform identity provider, CI trusts the organization's `ci_trust_configs`,
the external provider mode trusts the one realm in `KEYCLOAK_*`.
These are different principals (a person, an administrator, a pipeline), and
no configuration is shared between them: an identity provider trusted for
sign-in is not trusted for CI tokens, and the other way round.

Tests: `pkg/oidc/security_test.go` runs the same attacks against every flow
(algorithm confusion with the public key, `alg=none`, unknown `kid`, `kid`
flood, wrong `iss`/`aud`, expired, `nbf` in the future, oversized, forged or
tampered signature, loopback/private JWKS, http `jwks_uri`), plus the
sign-in nonce and Entra directory pinning.

## Global "Sign in with Microsoft" — nOAuth hardening (shipped)

The global OAuth path (`oauth.go`) uses the multi-tenant `/common` authority, so
**any** Entra tenant can complete the flow. Identity therefore comes from the
**verified `id_token`**, never the mutable Microsoft Graph `mail` attribute — a
rogue tenant can set a user's `mail` to a victim's address without owning the
domain (the "nOAuth" account-takeover class).

`getMicrosoftUserInfo` now:

- verifies the `id_token` (signature via Entra JWKS, audience == `client_id`,
  issuer `https://login.microsoftonline.com/{tid}/v2.0`; nonce is skipped only
  here because the code-flow `id_token` is delivered server-to-server), and
- **requires `xms_edov == true`** ("email domain owner verified") before trusting
  the `email` claim — parity with the verified-email requirement already enforced
  for Google and GitHub. A domain can be verified in exactly one Entra tenant, so
  a domain-verified email is a reliable identifier. Absent/false ⇒ login refused.

The account is also keyed on the immutable `(issuer, subject)` (here `oid`, see
"Accounts are keyed on the identity provider's user id" below); a different
federated identity presenting the same email is rejected.

> **Operator action required:** add the **`xms_edov`** optional claim (ID token)
> to the app registration used for `OAUTH_MICROSOFT_*` (Azure portal → App
> registration → Token configuration → Add optional claim → ID → `xms_edov`).
> Without it, Microsoft logins are refused fail-closed rather than trusting an
> unverified email.
>
> **Expected refusals (by design, not a bug):** because trust requires a
> domain-owner-verified email, the global button refuses **personal Microsoft
> accounts** (outlook.com / live.com / hotmail.com) and **B2B guest users whose
> email is on a domain not verified in the signing tenant**. Work/school accounts
> whose domain the tenant owns get `xms_edov == true` and sign in normally. Use
> the **per-tenant Entra SSO** path to admit specific external identities under an
> explicit domain allow-list.

## Accounts are keyed on the identity provider's user id

Accounts are global and the email address is mutable at the identity provider,
so every federated login finds the account by the provider's user id, never by
the email alone. The ids live in `user_identities` (migration 001306; the old
single `users.federated_issuer/subject` pair was copied there and migration
001483 dropped it):

| Path | Issuer | Subject | Scope |
|---|---|---|---|
| Organization OIDC, Okta / Google Workspace | verified `id_token` `iss` (`accounts.google.com` normalised to `https://accounts.google.com`) | `sub` | platform-wide |
| Organization OIDC, Entra ID; social Microsoft | verified `id_token` `iss` (contains the directory `tid`) | `oid` (the same for every app in the directory; `sub` is pairwise per app). Identities bound under `sub` are re-keyed on the next login. | platform-wide |
| Social Google | `https://accounts.google.com` | Google account id (`sub`) | platform-wide |
| Social GitHub | `https://github.com` | numeric user id | platform-wide |
| SAML | assertion `Issuer` (IdP entity id) | Entra ID: `{tenantid}/{objectidentifier}` from the claims Entra always sends, whatever the NameID is (each claim exactly once, one value), used only when the assertion's Issuer is `https://sts.windows.net/{tenantid}/` (an Entra issuer whose tenantid claim disagrees is refused; the same attribute names from another IdP are ignored); other IdPs: `NameID`, only when its format is `persistent`. An email-format NameID keys nothing: such an assertion is refused (existing connections included), and an email never opens an account that has a key recorded in the organization ([saml-sso.md](saml-sso.md#stable-user-id)). Identities bound under a persistent NameID are re-keyed to the Entra object id on the next login. | **the organization** whose IdP certificate signed it |

A SAML identity is scoped to its organization because the organization
configures the signing certificate: another organization can configure the
same entity id and `NameID` and must never reach an account bound elsewhere.
An OIDC identity is platform-wide because only the issuer holds the keys that
sign it (or, for social login, the provider's own API returned it).

Every federated login:

1. **Looks the identity up first.** A match is the account, whatever email the
   provider now sends. An email changed at the provider moves with the account:
   no second account is created and the login is not refused. The new address
   is stored only when no other account holds it, and, for organization SSO,
   only when the organization DNS-verified its domain (social logins rely on
   the provider's verified email). An address on a domain an organization proved
   moves only to another domain of the same organization, whichever provider
   sends the change. Otherwise the account keeps its email and the reason is
   logged; the sign-in goes on.
2. **Otherwise falls back to the email**, under the existing guards
   (proof-before-link, cross-IdP Case 3, DNS-verified domain for an unbound
   account of the same provider type, SAML membership + domain proof). An
   account already bound to **another subject at the same issuer**, or to
   another issuer, is refused (`ErrFederatedIdentityConflict`): that is another
   person presenting the same email. This closes the gap where the organization
   OIDC path compared the issuer only.
3. **Binds the identity** to the account it admitted: on account creation, and
   for an existing unbound account on its next login (its email matches the
   provider-verified email and no other subject from the issuer is bound). The
   database enforces one account per identity and one subject per issuer per
   account (two unique indexes), so concurrent logins cannot bind twice.

The identity store is required: a login that carries an identity is refused
when it is not wired. Erasing a member's personal data deletes their
identities, so a later sign-in never finds the anonymised account.

## No password for accounts the organization's SSO manages

An account that an organization's SSO signs in and that has no password of
its own gets no password through a self-service path
(`internal/app/auth/managed_sign_in.go`, research 539).

**The record.** Every organization sign-on (OIDC and SAML, whether or not
the IdP sends a stable identifier) records itself on the account before the
session is issued: `users.sso_signed_in_at` (first time) and
`users.sso_tenant_id` (the organization whose SSO signed it in first; never
overwritten). The same statement clears any outstanding set-password or reset
link of an account without a password. A failure to record refuses the
sign-in. Migration `20261126054521` fills both columns for accounts that
already hold an SSO identity (the organization only for SAML identities;
OIDC accounts get it at their next SSO sign-in).

**SSO-managed** = a local account with no password and `sso_signed_in_at`
set. Nothing is inferred from identities or sign-in history.

- **Forgot-password** stores no token and sends nothing for it. The HTTP
  answer is the one every address gets (the lookup runs after the response),
  and the service result is the one an unknown address gets. A failed lookup
  refuses the same way (fail closed); so does a server without the record
  wired, for any password-less account that has signed in.
- **Set-password and reset links.** The SSO sign-in clears an outstanding
  link in the database, so an administrator's 24-hour setup link stops
  working once the person signs in through the IdP. A link that still reaches
  an SSO-managed account (one written by any path after the sign-in) sets no
  password: `POST /auth/reset-password` answers "invalid or expired", as for a
  used link. The token clear and the conditional token consume are each one
  statement, so a reset racing the first SSO sign-in either consumes the link
  before the sign-in or finds it gone.
- **Password accounts are unaffected**, including one that linked the
  organization's SSO itself: its password and its own reset stay its own.
- **Break-glass.** Two kinds of account keep forgot-password even when
  SSO-managed:
  - an active **owner of the managing organization** (`sso_tenant_id`), while
    that organization is active and not scheduled for deletion. Its owners
    are its way in when its IdP fails (an SSO-enforced organization admits an
    owner with password plus second factor, below), and who owns it is that
    organization's own decision. Owning **any other** organization does not
    count, so an account cannot make itself break-glass by creating an
    organization. An account whose managing organization is unknown (an OIDC
    account not signed in since the upgrade) is not exempt until its next SSO
    sign-in.
  - an active **platform administrator** (the admin console needs a password
    of its own). A deactivated administrator does not count.

  Their link from before the SSO sign-in is still voided; they request a new
  one. The sealed console break-glass accounts never sign in through an
  organization's SSO, so they never become SSO-managed.
- The platform console's "send password reset" for such an account answers
  that no link can be sent; its copied reset link (installations without
  email) does not set a password either.

## Linking an existing account

A federated sign-in never adopts a password account because the identity
provider sends its email: it is refused with `403 ACCOUNT_LINK_REQUIRED`.

**One answer** (`internal/app/auth/sso_refusal.go`, spec
[organization-sign-in-one-answer.md](../specs/organization-sign-in-one-answer.md)).
An address without an account, a person who is not a member, an account with a
password and an account made another way get the same status, code and text (over
SAML the same `/login?error=saml_ask_admin`), no sooner than 300 ms after the
identity was verified. An organization runs its own identity provider, so any
difference would tell it which addresses have an account here. The reason is in
the server log.

**Admission in one step** (`internal/app/auth/federated_admission.go`). Whether a
person gets in is decided before anything is stored. The account, the link and the
membership are then stored in one transaction
(`postgres.TenantRepository.Admit`), after the seat check. With a seat limit the
seats are counted again in that transaction, one admission after the other, so
people who arrive together do not share the last seat. A person who is refused
is not linked, and no free seat leaves no account behind. When another sign-in of
the same person was first, the decision is made once more on what is stored.

The person links the organization's sign-in from their own account instead
(`internal/app/auth/sso_link.go`, Account > Security, "Organization sign-in").
This is how an organization's first owner, created by local sign-up, gets
the organization's sign-in, and so how "Require single sign-on" becomes
possible for them (the link counts as their sign-in through the organization's
identity provider). OIDC providers only (Entra ID, Okta, Google Workspace):
a SAML connection is listed on the sign-in page but has no link row. A SAML
identity binds on its first SAML sign-in only for an account without a
password; an account with one is refused and cannot link SAML yet, which the
console's SAML setup says. Plan:
[link-organization-sign-in.md](../specs/link-organization-sign-in.md).

| Route | Gate |
|---|---|
| `GET /api/v1/me/sso-links` | signed in; the caller's own active memberships only |
| `POST /api/v1/me/sso-links/{provider}/start` | proof typed for it, CSRF, rate limit |
| `POST /api/v1/me/sso-links/{provider}/complete` | signed in, rate limit; state bound to account, session, organization and browser, single use, expires |
| `DELETE /api/v1/me/sso-links/identities/{identity}` | proof typed for it, CSRF, rate limit |

Flow:

1. "Link" opens a dialog that asks for the authenticator code, or the password
   when two-factor authentication is off (`auth/link_proof.go`; never a recovery
   code, a recent sign-in does not count). The start refuses an organization
   the account is not an active member of (`403 SSO_NOT_A_MEMBER`, also for an
   unknown organization) before the proof is checked.
2. The start reuses the sign-in authorize step with a fresh authentication
   (`max_age=0`; `prompt=login`, for Google the `claims` parameter naming
   `auth_time`): the same server-side state
   record (PKCE verifier, nonce, browser-binding hash), plus a link record
   stored next to it under the hash of the state: account, session,
   organization, provider, redirect URI, the time of the start and the factor
   that proved it.
3. The identity provider returns to `/auth/sso/callback/{provider}`, the
   redirect URI the organization already registered. The web sees its link
   intent cookie and hands the code to `/auth/sso/link/{provider}`, which spends
   the state and binding cookies and calls the completion with the session
   cookie's token.
4. The completion spends the state (single use, browser binding) and its link
   record, and refuses (`400 SSO_INVALID_STATE`) unless the record exists and
   names this account, this session and this provider, the state asked for a
   fresh authentication and the start was proved. The session must still be
   active. Then the code is redeemed exactly as at sign-in
   (`redeemFederatedIdentity`: id_token signature, issuer, audience, nonce,
   `auth_time` within five minutes, Google `hd`, Entra `xms_edov`, allowed
   domains). The account must still be an active member of the organization.
   The identity is refused when it belongs to another account
   (`409 IDENTITY_LINKED_ELSEWHERE`) or when the account already holds another
   subject at that issuer (`409 PROVIDER_ALREADY_LINKED`). Every other session
   of the account is revoked before the identity is bound (fail closed). No
   session is issued.
5. The sign-in callback refuses a state that has a link record, and the link
   completion refuses one that has none: a link round trip never signs anyone
   in, and a sign-in round trip never links.

After a confirmed new sign-in the provider's email does not have to match the
account's: the person proved both. **Google** documents no way to ask for a new
sign-in and returns `auth_time` only to a published and verified app with
"Session age claims" on. Without a recent `auth_time`, a Google link is
accepted only when the token was issued after the link started and its verified
address is the account's own (trimmed and lower case, nothing else folded);
otherwise `403 SSO_LINK_OTHER_ADDRESS`. The browser may still be signed in at
Google as somebody else. The audit entry says which it was
(`provider_sign_in`: `fresh`, or `address matched, not fresh`). A link never
counts as a confirmation. Every other provider without a recent `auth_time` is
refused with `403 SSO_SIGN_IN_NOT_FRESH`. A password account keeps its own address afterwards: a later sign-in
through the organization never rewrites it (`returningFederatedUser`), since
the address is how the account signs in and recovers its password in every
organization.

Unlinking removes an organization OIDC identity from an account that has a
password (it keeps a way to sign in); an account without a password stays
managed by its organization (`409 IDENTITY_MANAGED_BY_ORGANIZATION`). It needs
the same proof and revokes the account's other sessions first. Link and unlink
write `auth.identity_linked` / `auth.identity_unlinked` (a link also to the
organization's audit log, provider `sso:<provider>`) and e-mail the account's
address.

## Home-realm sign-in for external members (RFC-058)

A session counts as an SSO sign-in only of the organization whose identity
provider issued it (`Session.FederatedFor`). There is one exception: an
**external member** of a host organization whose **home organization**
(the holder of their email domain) is trusted by the host, with the trust
accepted by the home. Such a member may use a session from the home's
identity provider. The check runs at token exchange and refresh
(`AuthService.assuranceAt`). The token then carries `auth_method=sso`, so
the per-request gate agrees.

- **Conditions:** the trust accepts home sign-in; the home still holds the
  member's domain; MFA evidence is present when the trust requires it.
- **Never accepted:** a password session, social login, a third
  organization's IdP, or a trust that is not accepted.
- **Hosts that require 2FA** additionally need MFA evidence on the session, or the home
  owner's attestation that its IdP enforces MFA.
- **MFA evidence** (`sessions.mfa_evidence`) is recorded at SSO callback, only
  from the verified id_token (`amr` contains `mfa`) or from the validated SAML
  assertion (a multi-factor `AuthnContextClassRef`).

## Enforce SSO per-tenant (with owner break-glass)

A tenant that has configured SSO can **require** its members to authenticate via
SSO instead of a local password — without ever locking its administrators out.

### Setting

`Settings.Security.SSOEnforced` (bool). The organization owner sees it in
`GET /tenants/{tenant}/settings` but cannot change it (the tenant PATCH returns
403); a platform administrator toggles it in the admin console, organization,
Single sign-on tab, via `PUT /api/v1/admin/tenants/{tenantId}/sso/enforcement`
(super admin, step-up, audited).

**Can't-enable guard:** enabling `sso_enforced` is refused (400, `ErrValidation`)
unless the tenant has a *usable* SSO path: an active per-tenant identity
provider or an enabled, complete SAML connection (IdP entity id, SSO URL and
certificate set) (`SSOService.HasUsableSSOPath`, which reuses
the exact `GetProvidersForTenant` resolution the login page uses). This stops an
admin enforcing SSO with no way for anyone to sign in. If the checker is not
wired the guard is skipped (logged) — the owner break-glass below is the real
lock-out guarantee.

**The last connection stays while SSO is required.** Deleting or turning off the
organization's last working connection (OpenID Connect or SAML), saving values
that stop it from working, or approving a waiting change that does so, answers
409 `LAST_SSO_CONNECTION` and changes nothing. A connection works when the login
page would offer it. The check, the write and turning the requirement on take the
organization's row lock (`internal/infra/postgres/sso_connection_guard.go`), so two
people acting at once cannot get past it. An organization that already has no
working connection can still correct or remove what it has. Spec:
[organization-connection-removal.md](../specs/organization-connection-removal.md).

**Turning a connection off at once.** A platform administrator can stop one
connection without an owner (`internal/app/signinlock`,
`POST /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off`):
a reason and a code entered for this act. In one transaction the connection goes
off, the sessions it started end with their refresh tokens, and the organization is
locked (`tenant_sso_locks`) unless the request says otherwise. It works for the last
connection too. `sessions.idp_connection_id` says which connection started a session;
a session of the organization's sign-on without one, or whose connection was removed,
ends as well, and with the lock those of connections that are off. A sign-in in
progress opens no session: the connection is read again before anything is written for
the person, and writing a session checks, under a lock shared with turning off, that its
connection is on. Saving a connection, or approving a waiting change, turns it on only
when that is part of the change. With no connection that is on, `POST .../sso/lock` locks
the organization by itself. While an organization is locked, adding, changing
or turning on a connection, approving such a change, and turning the requirement on
answer 409 `SSO_LOCKED` for everybody, until `POST .../sso/unlock`, which names the lock it removes. Directory provisioning is
answered 503 with `Retry-After` meanwhile (`middleware.SCIMLockGate`). A session of the
organization's sign-on then works only when it names a connection that is on
(`SessionRepository.GetByID`), so one that an API instance of an older version opened
during an update ends at its next renewal. It confirms no sensitive action. A connection
that such an instance turned on is named in `turned_on_since` of `GET .../sso/lock`, and
the console warns. Lock when the directory or an owner may be taken over; for a fault or a
short stop the lock is not needed, and the connection stays off until it is proposed again
and an owner approves. Removing a
connection and turning the requirement off still work. Removing deletes its stored settings
(with SAML, the certificate too), so it is set up again from the beginning, and sessions that
are already open continue; turning it off first ends them. API keys and connected AI
applications are not affected. Every active owner is told, with the reason. Spec:
[organization-sign-in-emergency-off.md](../specs/organization-sign-in-emergency-off.md).

**Verified-domain precondition** (research/232 D11): turning enforcement on
(off → on, today from the platform console,
`PUT /api/v1/admin/tenants/{tenantId}/sso/enforcement`) also needs at least one
domain the organization verified for SSO by DNS TXT
(`domainverify.Service.HasVerifiedSSODomain`). Otherwise the change is refused with 400:
"verify at least one of the organization's domains for SSO first". This check
fails closed: it refuses when it is not wired or the lookup fails. It does not
run when enforcement is already on, so re-saving and unrelated saves keep
working after a domain lapses. Turning enforcement off is never blocked.

**A lapsed domain does not lift enforcement** (threat T24). The
`domain-reverify` sweep downgrades a domain whose TXT record is gone to
`failed`, so it stops admitting new people through SSO (JIT, SCIM). Enforcement
**stays on**, because switching it off would reopen password sign-in to whoever
removed the DNS record. On the verified-to-failed transition the organization's
owners and administrators get an in-app alert (system alert, High) that names
the domain and says enforcement stays. It is sent once, and the owners decide
what to do (`TenantService.SSODomainVerificationLost`).

### How a session's login method is recorded

Each session row carries `sessions.auth_method` (migration `000192`), one of
`password | sso | saml`, and `sessions.idp_tenant_id` (migration `000269`), the
organization whose own identity provider issued it:

| Login path | `auth_method` | `idp_tenant_id` |
|------------|---------------|-----------------|
| local password (with or without 2FA) | `password` | NULL |
| organization OIDC callback (`SSOService.HandleCallback`) | `sso` | that organization |
| organization SAML ACS (`SSOService.CompleteFederatedLogin`) | `saml` | that organization |
| social OAuth — GitHub / Google / personal Microsoft (`OAuthService.createSession`) | `sso` | NULL |
| any session created before migration `000269` | as recorded | NULL |

Both are stamped *before* the row is persisted. Empty / unknown `auth_method`
values default to `password` — fail-closed.

**Why the issuing organization matters.** Users and sessions are global: one
sign-in can be exchanged (`POST /api/v1/auth/token {"tenant_id": …}`) for an
access token in every organization the account belongs to. If "federated" alone
were the exemption, a sign-in through organization B's SAML/OIDC provider — or a
GitHub login — would get into organization A while skipping A's SSO enforcement
and 2FA requirement, even though A never trusted that IdP.

So the exemption is per organization: **`Session.FederatedFor(tenantID)`** is
true only when the session is federated **and** `idp_tenant_id` is that tenant.
For every other organization the session is handled exactly like a password
session (`Session.AuthMethodFor(tenantID)` returns `password`). Social OAuth and
pre-`000269` sessions have no issuing organization, so they are exempt
**nowhere**. `AuthMethod.IsFederated()` alone must not drive a policy exemption.

The organization's own identity provider is its IdP: the login runs the
organization's own membership and domain checks.

### Enforcement point (tenant-selection / token-mint gate)

Enforcement lives in **`AuthService.enforceSSOPolicy`**, called from
`ExchangeToken` and `RefreshToken` (`internal/app/auth/service.go`) right after
membership is resolved and **before** a tenant-scoped access token is minted.
This is the single choke point a password session must pass to gain access to a
tenant (the JWT carries no tenant; `Login` only returns a global refresh token +
the list of memberships). The decision is the pure `ssoEnforcementDenied`:

The decision is made on the session's method **as seen by this tenant**
(`AuthMethodFor`):

| Session | Role | Tenant enforces SSO | Result |
|---------|------|---------------------|--------|
| password | member/admin/viewer | yes | **denied** — `ErrSSORequired` (403) |
| issued by **this** tenant's IdP (sso / saml) | any | yes | allowed (the tenant's own SSO login is never blocked) |
| issued by **another** organization's IdP | member/admin/viewer | yes | **denied** — sign in through this tenant's IdP |
| social OAuth, or recorded before `000269` | member/admin/viewer | yes | **denied** |
| any | **owner** | yes | allowed — **break-glass** |
| any | any | no | allowed (unaffected) |

The access token's `auth_method` claim is minted the same way
(`AuthMethodFor(tenant)` in `ExchangeToken`, `RefreshToken`, `CreateFirstTeam`
and invitation accept), so the per-request `SSOEnforcementGate` middleware makes
the same decision: a token minted for organization A from organization B's SSO
session carries `auth_method: "password"` and is refused if A enforces SSO, even
if A turned enforcement on after the token was minted.

Re-checked on every `RefreshToken`, so toggling enforcement on takes effect the
next time a password session refreshes (an already-minted access token stays
valid until it expires — a bounded window; see follow-ups).

### Break-glass guarantee

The tenant **OWNER is always exempt** and can password-login into an
SSO-enforced tenant. Enabling SSO enforcement therefore can *never* lock every
administrator out — the owner can always get in and turn it back off. The SSO
login path itself is never gated (a session from the tenant's own IdP always
passes), so an enforced tenant always admits the very login method it requires.

### Behavior change (migration `000269`)

Sessions created before the issuing organization was recorded have none, and are
treated as not exempt anywhere (fail closed). After the upgrade, a non-owner
member of an SSO-enforced organization whose current session came from SSO is
refused at the next token refresh (`403`, "requires SSO sign-in") and simply
signs in again through the organization's IdP. Likewise, a federated session
used for an organization that requires 2FA (`mfa_required`) gets
`MFA_ENROLLMENT_REQUIRED` unless that organization's IdP issued it; see
[user-two-factor-authentication.md](user-two-factor-authentication.md).

## Known follow-ups (not yet shipped)

- **SAML / SCIM**: organization SAML 2.0 SSO and SCIM provisioning are documented in [saml-sso.md](saml-sso.md) and [scim-provisioning.md](scim-provisioning.md).
- **SAML linking**: an existing password account links an organization's OIDC
  sign-in only; linking a SAML identity (`Linking an existing account`) is not
  built yet.
- **Second factor after the organization's sign-in**: a linked password
  account that signs in through the organization's identity provider is not
  asked for its own authenticator code (an SSO session, as for every SSO
  account). Running the account's second step there needs the step to keep
  the session an SSO sign-in of that organization.
- **SSO-enforcement residual window** — closed: the access token carries the
  `auth_method` claim (per tenant, see above) and `SSOEnforcementGate`
  re-checks it on every request (cached for 60 s).
- **Invitation accept does not run the mint-time policy gates.**
  `AcceptInvitationWithRefreshToken` mints a token for the joined organization
  without `enforceSSOPolicy` / `enforceMFAPolicy`. The per-request SSO gate still
  refuses a non-SSO token for an SSO-enforced organization; the 2FA requirement
  applies from the next refresh (within one access-token lifetime).

## Default role of just-in-time members

An SSO provider (OIDC or SAML) may
only provision **viewer** (the default), **remediator** or **member**
(`tenant.JITRoles`, decision B18). `remediation_lead` and `admin` are
refused when the provider is saved, and a provider stored before this rule
with `admin` provisions viewers: an IdP misconfiguration must not mint
administrators. Admins are promoted explicitly.
