# Session refresh: rotation, reuse detection and the rotation grace

A signed-in browser holds a short-lived access token (`AUTH_ACCESS_TOKEN_DURATION`,
15 minutes) and a refresh token (`AUTH_REFRESH_TOKEN_DURATION`, 7 days) inside a
session (`AUTH_SESSION_DURATION`, 30 days). `POST /api/v1/auth/refresh` trades the
refresh token for a new tenant-scoped access token and a new refresh token.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (Web Lock across tabs)
    participant N as Next server-refresh (single flight, 20 s)
    box API
    participant A as AuthService.RefreshToken
    end
    participant DB as Postgres refresh_tokens, sessions
    participant R as Redis revocation store
    B->>N: refresh
    N->>A: POST /api/v1/auth/refresh {tenant_id}, refresh_token cookie + CheckDoubleSubmit (crossSite, 20/min)
    A->>DB: JWT signature, lookup by SHA-256
    alt token already used
        A->>A: rotationGraceSuccessor - grace 30 s (5 s on /auth/token), same successor, session, family, client fingerprint
        alt inside grace
            A-->>N: the same derived successor, no new row
        else
            A->>DB: onRefreshTokenReuse - revoke family, session tokens, session
            A->>R: blacklist session, audit auth.session_revoked reason refresh_token_reuse
            A-->>N: 401 REFRESH_TOKEN_REUSED
        end
    else valid
        A->>A: session active, user active, not break-glass, organizationOpen, membership, policy chain
        A->>DB: RotateIfUnused - exactly one winner, successor same family, 7 d
        A-->>N: 200 access_token 900 s, rotated refresh_token cookie, new csrf_token cookie
    end
```

`/auth/refresh`, `/auth/token` (organization switch) and `/auth/account-token`
(the refresh of an account-only session) have the grace, with the same rules:
two tabs of one browser opening two organizations at the same moment, or a tab
that missed a rotation by seconds, get the successor the first request issued,
each with an access token for the organization it asked for (none for
`/auth/account-token`). `/auth/token` checks the organization's rules first;
it and `/auth/account-token` rotate through `rotateRefreshToken` (a derived
successor), so a grace request can rebuild it. `/auth/account-token` has the
full `/auth/refresh` window: it is what the web server calls in the background
for a session without an organization's token, and the web's per-process lock
does not cover two tabs on two web servers. `/auth/create-first-team`,
`/invitations/accept-with-refresh` and `/auth/mfa/enroll/session` spend the
token with `spendRefreshToken` (`MarkUsedIfUnused`) and have no grace.

## CSRF

```mermaid
flowchart TD
    R["Unsafe request"] --> T{"Credential source"}
    T -- "Authorization Bearer JWT, oct_ key, sensor or CI credential" --> P["No CSRF check"]
    T -- "auth_token cookie (UnifiedAuth)" --> D{"X-CSRF-Token == csrf_token cookie, constant time"}
    T -- "refresh_token cookie on refresh-token routes" --> D
    T -- "pre-session POST (login, register, verify, MFA, SSO callback)" --> O{"RejectCrossSiteBrowser - Origin is Host or CORS_ALLOWED_ORIGINS, or Sec-Fetch-Site same-origin"}
    T -- "SAML ACS, back-channel logout" --> SIG["Signed by the IdP, no CSRF"]
    D -- "yes" --> OK["Allowed"]
    D -- "no" --> X["403 CSRF token invalid"]
    O -- "yes" --> OK
    O -- "no" --> XO["403 Cross-origin request refused"]
```

`csrf_token` is not HttpOnly (the page copies it into the header), SameSite
from `AUTH_COOKIE_SAMESITE` (default Lax), max age the refresh lifetime; it is
set at login and replaced at every refresh (`middleware/csrf.go`,
`middleware/unified_auth.go`, `middleware/cross_site.go`). The platform
console uses its own `admin_csrf` cookie, HttpOnly, SameSite Strict, bound to
the console session by HMAC.

## Rotation and reuse detection

Every refresh spends the presented token and issues its successor in the same
token family (`refresh_tokens.family`). The spend is one conditional update in a
transaction that also inserts the successor (`RefreshTokenRepository.RotateIfUnused`):
of several concurrent rotations of one token exactly one wins.

A token presented again after it was rotated means a second copy exists. Outside
the grace below, the session ends: the family, every refresh token of the session
and (through the revocation store) its access tokens are revoked, and
`auth.session_revoked` is audited with `reason = refresh_token_reuse`, severity high.

## Rotation grace

The web console makes many requests at once. When the access token expires, each
of them can reach a refresh with the same refresh token, and requests the browser
sent before the first refresh answered still carry the old cookie after it. Without
a grace, the first one rotates the token and the rest look like theft, so the user
is signed out.

For `AUTH_REFRESH_REUSE_GRACE` (default 30 s, at most 2 min, 0 turns it off) after
a rotation, presenting the replaced token again returns the **same successor** the
rotation issued, plus a fresh access token for the requested organization. No new
token is minted, so the family stays one chain. All of these must hold, otherwise
the request is a reuse and ends the session:

- the replaced token is the immediately previous one: its successor is still
  unused, not revoked and not expired (once the successor rotates, the grace is gone);
- the successor belongs to the same user, session and family;
- the rotation happened at most the grace ago and the token was not revoked since
  (signing out revokes every token of the session, used ones included). On
  `/auth/token` (open or switch an organization, one click) the window is the
  grace but at most 5 s (`ExchangeReuseGraceMax`); `/auth/refresh` keeps the
  configured grace;
- the same client presents it: a hash of the user agent **and the client
  binding** recorded at rotation (`refresh_tokens.rotated_fingerprint`) matches,
  compared in constant time. The client binding is a random 256-bit secret the
  web server keeps per browser in its own HttpOnly cookie (`refresh_bind`, set
  by `web/src/proxy.ts` on the first page response that lacks it) and forwards
  as `X-Refresh-Client-Binding` on its calls to the API
  (`web/src/lib/api/browser-context-headers.ts`). It never travels with the
  refresh token, so a copy of the refresh token alone, plus a user agent anyone
  can guess, does not collect the successor. A request without a binding (an API
  client posting the token in the body, or a browser before its first page load
  after the upgrade) gets no grace: every re-presented token ends the session. A
  grace hand-out is audited (`auth.refresh_grace`,
  low severity, with the session and the flow) so a successor that left twice
  can be seen.

Every refusal the refresh applies (suspended account or organization, membership,
SSO, two-factor, email verification and the other organization policies) runs before
the grace hands anything out. A grace request for an organization the user is not a
member of is refused like any other and does not end the session.

### No secret at rest

The successor is not stored. It is derived: its `jti` is an HMAC of the replaced
token's id under the signing secret, and its issue and expiry times are the
successor row's `created_at` and `expires_at` (whole seconds). HS256 signing is
deterministic, so a grace request rebuilds the identical token string and checks it
against the stored hash (constant time) before returning it. The rotation record on
the replaced row is only `successor_id` and `rotated_fingerprint`; rotated rows are
deleted an hour after use (`DeleteExpired`).

### Threat model

- **Stolen refresh token used after the real client refreshed.** Outside the grace,
  from another user agent, or without the browser's client binding, it ends the
  session as before. A copied token (from a log, a proxy or a response body) plus
  a guessed user agent is not enough inside the grace. Out of scope: an attacker
  who holds the whole cookie jar of the browser (both cookies) inside the window
  receives the same successor as the real client; both then hold one chain, and
  the next rotation by either makes the other's copy a reuse, which ends the
  session. The window is bounded (2 min hard cap, 5 s on `/auth/token`).
- **Forked family.** Impossible: the grace never mints, and the rotation is a single
  transactional winner.
- **Tenant isolation.** Refresh tokens are global to the user; the access token is
  scoped to the requested organization after the membership check, on the grace path
  too.
- **Logs.** Token values are never logged; the grace path logs the session id only.

## Web console

The Next.js server refreshes through one single-flight function
(`web/src/lib/server-refresh.ts`): concurrent and recent (20 s) calls with the same
refresh token from the same browser share one API call and its result, keyed by a
SHA-256 of the organization, the token and the client binding. A caller with the
token but another binding, or none, is sent to the API, so the rules above decide.
A signed-in browser gets its binding before the page: a page load without the cookie is
answered once with the same address and the cookie (`bindingFirst` in
`web/src/lib/refresh-binding.ts`), so pages opened together use one binding before
their first call. A client navigation never sets it, since the open page may have a
refresh running without one. If the cookie does not come back, the page loads anyway.
In the browser, refreshes share one in-tab promise and a cross-tab Web Lock, and a
refresh another tab finished moments ago is reused instead of repeated. When a
session ends, the sign-in page says why (signed out elsewhere or for safety,
expired, or ended by an administrator). The other tabs of the browser close with it
(`web/docs/organization-switch.md`).

A refresh the organization refuses is not a dead session
(`web/src/lib/auth/refresh-failure.ts`). Only a 401 or `OWN_SIGN_IN_REQUIRED`
signs the person out. `MFA_ENROLLMENT_REQUIRED` opens the two-factor setup.
`SSO_REQUIRED`, `MFA_IDP_EVIDENCE_REQUIRED`, `EMAIL_NOT_VERIFIED`,
`PERSONAL_ACCOUNTS_BLOCKED` and `ORGANIZATION_SUSPENDED` keep the session (the
API refused before spending the refresh token): `/api/auth/refresh` drops only
that organization's access token and selection, and the browser opens
`/welcome?notice=<reason>&org=<slug>`, which names the reason and its one next
step (that organization's identity provider, the verification link, a work
account; nothing for a suspension). Only known notice values and a valid slug
show anything.

The sign-in landing (`/auth/continue`, `web/src/features/auth/lib/sign-in-landing.ts`)
does the same for a person whose one organization refuses the new session: it
keeps the account-only session and opens `/welcome?notice=<reason>&org=<slug>`.
When the memberships listing already gives that organization a refusing `admission`, the landing
uses it and sends no token request; a token request that gets no decision (no answer, 429, 5xx)
lands on `/welcome?start_failed=1`, never on a plain account space.
There `OWN_SIGN_IN_REQUIRED` (a session from another organization's identity
provider) is a notice too, with "Sign in with your own account", since no
organization was open yet and the account settings stay reachable. A page
request with a session but no organization selected and none of the landing's
cookies (the account-only marker, the picker's list) goes to `/auth/continue`
first (`web/src/lib/middleware/auth.ts`), so an app page never loads without
an organization and the client never guesses from a `TENANT_REQUIRED` answer.
