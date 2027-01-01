# User onboarding and organization access policy

How people get an account and into an organization, and the two organization
access policies (allowed email domains, IP allowlist). Design and rationale:
[RFC-025](../rfcs/RFC-025-user-onboarding.md).

## Ways in

| Way | Endpoint(s) | Gate |
|-----|-------------|------|
| Organization admin creates the user | `POST /api/v1/tenants/{tenant}/users` | owner/admin of the organization |
| New set-password link for a pending account | `POST /api/v1/tenants/{tenant}/users/{userId}/setup-link` | owner/admin; account unused and in this organization only |
| Platform admin creates the **first owner** of an organization with no owner | `POST /api/v1/admin/tenants/{tenantId}/users` | console session, ops_admin+ (audited); 409 once the organization has an owner, active or suspended — see [First owner](#first-owner-platform-administrator) |
| Platform admin recovers an organization whose owners are all suspended, blocked or erased | `POST /api/v1/admin/tenants/{tenantId}/users` with `"recovery": true` | console session, **super_admin** (403 otherwise); link emailed only; audited as `organization.owner_recovery` and at critical severity in the organization |
| Platform admin creates an organization with a new owner | `POST /api/v1/admin/tenants` (`owner_email` without an account) | console session, ops_admin+ (audited) |
| Platform admin creates an organization for an existing account | `POST /api/v1/admin/tenants` (`owner_email` of an account): the organization is created with no owner and the account gets an [ownership invitation](organization-ownership-invitations.md); it becomes the owner only by accepting (step-up) | console session, ops_admin+ (audited); the invitee accepts with `POST /api/v1/me/ownership-invitations/{id}/accept` |
| First organization at install | `bootstrap-admin -org-name … -org-owner-email …` (CLI, same service as the console path) | database credentials; audited with actor `bootstrap-admin` |
| Invitation | `POST /api/v1/tenants/{tenant}/invitations`, then register with `invitation_token` (if no account) and `POST /api/v1/invitations/accept` with `{"token"}` in the body | owner/admin to invite; the token + matching email to accept |
| Organization SSO (OIDC/SAML JIT) | `/api/v1/auth/sso/*`, `/api/v1/auth/saml/{connection}/*` | provider active + auto-provision + DNS-verified domain **with purpose `sso`** (set up in the admin console; a domain the organization verified itself for EASM never admits users, research/22 E6) + allowed domains |
| Self-registration (email, or the first Google/GitHub/Microsoft sign-in) | `POST /api/v1/auth/register`, `/api/v1/auth/oauth/*` | the sign-up policy is `self_service`, or a pending invitation for the email ([Admission](#admission-one-rule-for-every-path)) |

## Flow

Self-registration, email verification and the first organization:

```mermaid
sequenceDiagram
    autonumber
    participant W as Web (registerAction, /onboarding/create-team)
    box API, public auth group
    participant H as LocalAuthHandler
    participant S as AuthService
    end
    participant DB as Postgres users, tenants, tenant_members
    W->>H: POST /api/v1/auth/register (crossSite, registerRL 3/min/IP, optional CAPTCHA)
    H->>S: Register
    S->>S: pendingInvitationFor, signupdom.Admit (SIGNUP_MODE ceiling + console policy)
    S-->>W: 403 SIGNUP_NOT_AVAILABLE or SSO_REQUIRED, nothing written
    S->>S: password policy before any lookup (400 PASSWORD_*)
    alt email exists
        S-->>W: 201 same body as a new account, set-password link mailed to an unverified local account
    else new
        S->>DB: users (bcrypt), email_verification_token SHA-256, 24 h
        S->>DB: signup_events account_created, audit user.registered
        S-->>W: 201 requires_verification, mail sent async
    end
    W->>H: POST /api/v1/auth/verify-email (crossSite, 3/min) - 400 INVALID_VERIFICATION_TOKEN
    W->>H: POST /api/v1/auth/login, then /auth/account-token (no membership)
    W->>H: POST /api/v1/auth/create-first-team (crossSite, registerRL, refresh token)
    S->>S: selfServiceTenantCreation else 403 ORGANIZATION_CREATION_DISABLED
    S->>DB: CreateWithOwner (tenants + owner membership), audit tenant.created
    S->>S: apply module_preset_id (the starting set picked on the form), best effort
    S->>S: enforceMFAPolicy after the organization exists
    S-->>W: spend refresh token (no grace), rotated refresh token + owner access token
    S-->>W: or, owner needs 2FA: 201 mfa_required, rotated refresh token, no access token
```

The starting set picked on the create form (`module_preset_id`, a preset of
`pkg/domain/module/presets.go`) travels with the create request on both
create-first-team and `POST /tenants`; an unknown id is refused (400) before
anything is created. When the new organization requires two-factor
authentication from its owner, create-first-team answers 201 with
`mfa_required: true` and no access token: the session stays signed in (it was
valid before and opens no organization without the factor), and the web
continues to `/two-factor-setup?org=<id>`, which completes the factor in place
through `POST /auth/mfa/enroll/session` (that step still asks for a sign-in
within the last 15 minutes) and then opens the organization.

Invitation accept (`POST /api/v1/invitations/accept-with-refresh`, account
with no organization yet):

```mermaid
sequenceDiagram
    autonumber
    participant W as Web /invitations
    box API
    participant S as AuthService
    participant T as TenantService
    end
    participant DB as Postgres
    W->>S: POST /api/v1/invitations/accept-with-refresh {token} (refresh cookie + CSRF pair)
    S->>S: refresh token valid, unused, session active
    S->>T: acceptInvitation(email, token hash)
    T->>T: email equals, pending, not expired, no active membership, requireInvitable, authorizeInvitationGrant
    T->>DB: AcceptInvitationTx - membership + roles + teams, invitation accepted, audit invitation.accepted
    S->>S: policy chain - email verification, SSO, IdP binding, MFA, personal, outside-privilege
    alt a policy refuses
        S-->>W: 403 (MFA_ENROLLMENT_REQUIRED, EMAIL_NOT_VERIFIED ...), the membership already exists
    else
        S-->>W: spend refresh token, new pair, cookies auth_token, refresh_token, app_tenant, csrf_token
    end
```

`AcceptInvitationWithRefreshToken` and `CreateFirstTeam` read the refresh
token themselves instead of through `refreshForMint`, so they do not re-check
that the account is active, not break-glass and that the organization is
open; a blocked account is stopped only because blocking revokes its refresh
tokens. Their policy checks run after the membership or organization is
written.

## Sign-up ceiling

The deployment's server configuration sets a **ceiling** that no API can
change ([RFC-104](../rfcs/RFC-104-signup-modes-and-joining.md)):

| `SIGNUP_MODE` | Meaning |
|---------------|---------|
| `disabled` (default) | No public account creation of any kind. Accounts come from a platform administrator, an invitation or an organization's SSO; organizations from a platform administrator. |
| `domain` | Public sign-up only for addresses on an organization's verified domain; such a person joins that organization and never creates one. |
| `open` | Anyone may sign up and create an organization (the hosted service), within the console policy and the limits. |

The console policy below is a runtime switch **under** the ceiling. The
policy in force is the stored policy clamped to the ceiling
(`signup.Ceiling.Clamp`): with `disabled` or `domain`, a stored
`self_service` acts as `admin_only`, and `PUT /api/v1/admin/settings/signup`
with `self_service` answers 409 `SIGNUP_LOCKED_BY_DEPLOYMENT` before the
authenticator code is checked. Opening sign-up therefore needs two keys: the
server configuration and a super admin with a fresh authenticator code. A
stolen console session cannot open registration on a closed deployment.
Lowering `SIGNUP_MODE` closes sign-up at the next start with no console change.

Start-up refuses to run when:

- `SIGNUP_MODE` is not `disabled`, `domain` or `open`;
- `SIGNUP_MODE=domain` or `open` and the platform e-mail (Settings > E-mail) is
  not set: every self-registered address must be verified. Set it with
  `bootstrap-admin` (`BOOTSTRAP_SMTP_*`), or start with `disabled`, set it in
  the console and restart. While running, public sign-up is also closed
  whenever the e-mail settings stop working;
- `SIGNUP_MODE=domain` or `open` with `AUTH_PROVIDER=oidc` (no local accounts);
- `SIGNUP_MODE=open` with `APP_ENV=production` and no
  `CAPTCHA_TURNSTILE_SECRET`/`CAPTCHA_TURNSTILE_SITE_KEY`, unless
  `SIGNUP_CAPTCHA=off-i-understand` accepts open sign-up without a CAPTCHA;
- the retired `TENANT_CREATION_MODE` is still set (`admin_only` is
  `SIGNUP_MODE=disabled`, `self_service` is `SIGNUP_MODE=open`).

A deployment with `domain` or `open` logs a WARN line at every start.

### Email verification of self-registered accounts

Under `domain` and `open` every account created by self-registration (no
pending invitation for that exact address) verifies its address before it can
sign in. The verification rule is decided before the account lookup, the same
way for a new and an existing address, so it does not enumerate.

- An invitation token is **not mailbox proof**. The inviter sees the raw token
  (the create response and the "Copy invite link" action carry it), so
  registering with it never marks the address verified. The account stays
  unverified until its holder follows the verification link the platform
  mails, and until then it is offered no other organization's invitation and
  no join-by-domain. The one exception is an invitation from an organization
  that has verified the address's domain (the same rule that lets it create
  the account directly): that organization may vouch for the address. The
  token still lets its holder accept that one invitation, which grants only
  that organization's seat. If the real holder
  registers the address later, the existing-unverified path mails a
  set-password link that replaces the first registrant's password. A platform
  that can send no mail at all (no SMTP anywhere) cannot verify and keeps the
  old behaviour.
- Whether an address is verified belongs to the account, not to one organization.
  `security.email_verification_mode` is `auto` (the default: the platform rule,
  verify when the platform can send e-mail) or `always` (members must have a
  verified address to **enter that organization**: the token exchange for it is
  refused until the address is verified, other organizations the account belongs
  to are not affected). The former `never` is retired: it is refused on write and
  a stored `never` reads as `auto`, because skipping verification for one
  organization let an unverified account into every other one. It never decides
  public sign-up: there is no "the only organization is the default" rule, and
  an invitation token for another address does not make its organization's
  setting apply.
- Missing SMTP never skips verification there. Start-up refuses `domain`/`open`
  without the platform e-mail, and sign-up closes at run time without it.
- Under `disabled` only invited and administrator-created accounts exist; the
  organization setting, then the platform e-mail (auto: no e-mail, no
  verification) and `AUTH_REQUIRE_EMAIL_VERIFICATION` apply as before.

## Sign-up policy (Console > Settings > Sign-up)

Who may create an account and who may create an organization on this
deployment is **one platform setting** with two decisions, `signup_policy` in
`platform_settings` (migration 001313), edited in the admin console:

| `accounts` | Who may create an account by public sign-up |
|------------|---------------------------------------------|
| `closed` (default) | Nobody. Accounts come from an administrator, an invitation or an organization's SSO/SCIM. |
| `domain` | Only an address on a domain an organization verified and opened to joining; the account joins that organization and never creates one. |
| `open` | Anyone (not a disposable address). |

| `mode` | Who may create an organization |
|--------|--------------------------------|
| `admin_only` (default) | Only a platform administrator (console, `bootstrap-admin -org-*`). |
| `self_service` | Anyone signed in (create-first-team, `POST /tenants`). Needs `accounts: open`. |

`accounts: open` with `mode: admin_only` lets the hosted service keep sign-up
open while it pauses organization creation (an abuse wave). A policy stored
before `accounts` existed reads as `open` with `self_service` and `closed`
otherwise.

Plus `request_access`: whether people who cannot sign up may ask for an
organization (the request queue follows in its own change), and
`personal_organization`: "Create a personal organization on sign-up" (off by
default, needs `self_service`; see
[Personal organization at sign-up](#personal-organization-at-sign-up)).

- **Who reads it.** create-first-team, `POST /tenants` and
  `GET /auth/providers` (`tenant_creation_mode`, which the web uses to offer
  "create organization"; `registration_enabled` and `signup_accounts`, which
  decide "Sign up") read it per request (`signup.Service.Current`,
  cached 15 s per replica).
- **Fail-closed.** Nothing stored or a read error means `admin_only`.
- **Ceiling.** The value in force is clamped to `SIGNUP_MODE` (see
  [Sign-up ceiling](#sign-up-ceiling)). `GET` reports the stored
  `mode` and `accounts`, the `deployment_mode`, `max_accounts`,
  `self_service_locked`, and the `effective_mode` and `effective_accounts`;
  the console shows the choices above the ceiling locked with the reason.
- **Seeding.** `SIGNUP_MODE` seeds the first value at start-up when no row
  exists (`source: environment`), the widest the ceiling allows: `open` seeds
  `accounts: open` + `self_service`, `domain` seeds `accounts: domain` +
  `admin_only`, `disabled` seeds `closed` + `admin_only`. After that the stored value wins (still clamped); the console
  shows where the value came from.
- **Changing it.** `PUT /api/v1/admin/settings/signup` with the version that
  was read (409 when another administrator saved since) needs a **super admin**
  and a **fresh authenticator code** (`STEP_UP_REQUIRED` / 401 without or with
  a wrong one). Every change writes a **critical** admin audit row
  (`platform.signup_policy_changed`, before and after), a WARN line with
  `alert=signup_policy_changed`, and emails every other active administrator.
  Any administrator may read it (`GET`).
- **No lock-out.** A mode change never touches existing organizations,
  members, invitations or sessions; it decides only who may create a new
  organization from then on.

### Admission: one rule for every path

Every path that would write an account or an organization asks one function,
`signup.Admit` (`pkg/domain/signup/admit.go`), so the paths cannot drift:

| Creating | Admitted when | Path |
|----------|---------------|------|
| an organization | the policy in force is `self_service` (so `accounts: open`) | create-first-team, `POST /tenants` |
| an account | **refused first** (`sso_required`, nothing written) when the address is on a domain whose organization requires its SSO, except through that SSO itself | register, first social sign-in |
| an account | an organization's SSO admits the identity (JIT: auto-provision, DNS-verified SSO domain, allowed domains), in either mode | OIDC/SAML callbacks |
| an account | a pending invitation is addressed to the email, in either mode | register with the invitation token; a social sign-in whose verified email has a pending invitation |
| an account | `accounts: open` and the email is not on a disposable-address service (`pkg/emaildomain`) | register, first social sign-in |
| an account (`domain_account`) | `accounts: domain`, the verified email is on a joinable domain of an organization, not disposable; the account joins that organization by its join policy and never creates one | register, first social sign-in |

Anything else is refused **before anything is written**: no `users`,
`sessions`, `refresh_tokens` or membership row. Register and the social
callback answer one refusal, 403 `SIGNUP_NOT_AVAILABLE` ("Your organization
isn't set up yet"), whatever the reason, and the web sends the person to
`/not-set-up` (en/vi), which names no organization. An account that already
exists signs in as before: a mode change never locks anyone out.

`AUTH_ALLOW_REGISTRATION` and `TENANT_CREATION_MODE` are retired: start-up
refuses to run while either is set and names `SIGNUP_MODE` instead.

### Social sign-in and the e-mail it can prove

A social provider vouches for an address only where it runs the mailbox. The sign-in
treats the address as proved (and so lets it create an account on a claimed domain, join
by domain policy, claim an invitation or claim a provisioned seat) in these cases only:

| Provider | The address is proved when |
|---|---|
| Google | it is on `gmail.com` or `googlemail.com`, or the id_token's hosted-domain (`hd`) claim equals the address's domain |
| GitHub | never (only the primary address GitHub verified is read, and it is used for sign-in only) |
| Microsoft | the domain-owner-verified claim is present (always required) |

Otherwise (for example a personal Google account created on a company address):

- an account already bound to that provider identity signs in as before;
- an existing account of the same provider that was never bound is bound only for
  GitHub or an address proved as above; otherwise the sign-in is refused with
  `EMAIL_NOT_AUTHORITATIVE` and the person signs in with their password (or asks an
  administrator) and links the provider afterwards;
- a passwordless account provisioned by an organization is not claimed;
- a new account is created only where sign-up is open, **unverified**, with no domain
  join and no invitation claim; under `domain` sign-up and `admin_only` nothing is written.

A sign-in whose verified address belongs to an account that signs in another
way answers `409 OAUTH_ACCOUNT_EXISTS` and changes nothing on that account. The
person signs in to the account and confirms the link, or links the provider
from Account > Security. Nothing links by itself:
[linking Google, GitHub and Microsoft sign-in](social-login-linking.md).

### Domain sign-up policy (Settings > Domains, owner only)

An organization that holds a domain **verified for SSO** (exclusive
platform-wide, DNS TXT, set up by the platform administrator) decides what
that claim does to accounts on the domain. Every effect is **off by default**
and applies only while the claim is verified and unambiguous: a lapsed claim
(DNS proof gone) or a claim in conflict stops every effect at once.

| Setting | Effect |
|---------|--------|
| `join_policy` `off` / `approval` / `auto` | Whether a verified holder of an address on the domain may ask to join (`approval`) or joins at once (`auto`); with `accounts: domain` this is what admits a public sign-up (`domain_account`) |
| `join_role` `viewer` / `fixer` / `member` | Role of people who join by domain; never an administrator |
| `discoverable` | Show the organization to verified holders of the domain during onboarding |
| `sso_required` | Refuse password and social sign-up for addresses on the domain (403 `SSO_REQUIRED`, nothing written); they come in through the organization's SSO. Needs a working SSO connection |
| `block_new_workspaces` | Accounts on the domain cannot create organizations (create-first-team, `POST /tenants`) |
| `include_subdomains` | The effects also cover `*.domain` addresses; the exact claim of a subdomain wins |

- `GET /api/v1/organization/settings/domains` (owner or admin) lists the
  organization's domains with their policy and `effective`.
- `PUT /api/v1/organization/settings/domains/{domain_id}/signup-policy`
  (owner, step-up) changes it; audited as
  `sso.verified_domain_signup_policy_changed` (high). A domain id of another
  organization answers 404.
- **Existing accounts.** The first time `sso_required` or
  `block_new_workspaces` turns on, every active account on the domain outside
  the organization gets its own e-mail naming only the domain (once,
  `capture_notified_at`). Nothing is moved: the account's other organizations
  and data stay its own and are never shown to the claimant.
- An unreadable domain policy refuses the sign-up or the organization
  creation (fail-closed).

### Onboarding fork and join requests

An account with no organization (after sign-up and email verification) is
offered, in this order:

1. its **pending invitations** (only to the verified address they were sent
   to);
2. the organization that claims its **verified email domain**, when that
   organization set `discoverable` and a join policy (`auto`: join; `approval`:
   ask to join). An organization that is not discoverable is never revealed,
   and nothing is offered by domain before the address is verified;
3. **create an organization**, when the policy in force allows it and the
   domain does not block it.

Routes (refresh-token authenticated like create-first-team, cross-site
refused, rate limited):

- `POST /api/v1/auth/onboarding/options` returns the offers. Each carries an
  opaque `ref`: kind, organization, target and expiry under an HMAC bound to
  the account (30 minutes; the key is derived from the session secret under
  its own label). No organization id or slug reaches the client.
- `POST /api/v1/auth/onboarding/accept` with `{ref}` re-checks everything now
  (verified address, the same claim still governing the address, still
  discoverable and joinable, the invitation still pending) and then accepts
  the invitation (the verified address stands in for the emailed token), joins
  at once with the domain's role (`auto`, audited `member.joined_by_domain`,
  admins notified), or creates a **join request** (`approval`). A stale or
  foreign reference answers 409 `OFFER_UNAVAILABLE`.

Web: `/onboarding/create-team` shows this fork (invitations, the
organization of the verified domain with Join / Ask to join and a "waiting for
approval" state, then the create form when allowed). Joining selects the new
organization at once (the accept answer carries `organization_id` for the
account's own new membership). Owners and admins see waiting requests on
Settings > Members; owners set the domain policy on Settings > Domains (admins
read it). A sign-up refused with `SSO_REQUIRED` sends the person to email-first
sign-in, which routes the address to the organization's SSO.

Join requests (`organization_join_requests`, migration 002830): one pending
per person and organization, at most 5 per person per day, expire after 30
days; decided and expired rows are purged 30 days later
(`join-request-purge` controller). The organization's inbox:

- `GET /api/v1/organization/join-requests` (owner or admin, `team:members:read`):
  waiting requests with the requester's email, name and verification;
- `POST .../join-requests/{id}/approve` `{role}` (owner or admin,
  `team:members:write`): role `viewer`, `fixer` (Remediator) or `member` only
  (nobody becomes an administrator by request), creates the membership with no
  data scope;
- `POST .../join-requests/{id}/reject`: the requester is not told who decided.

Every query is scoped to the organization (or to the requester); another
organization's request id answers 404. Audited: `join_request.created`,
`join_request.approved`, `join_request.rejected`.

### Request access

When the policy is `admin_only` with `request_access` on, the "not set up"
page, the sign-in page ("Need access? Request access", in place of the sign-up
link) and the closed `/register` page offer **Request access**
(`/request-access`, en/vi). `GET /auth/providers` reports the switch as
`request_access`:

- `POST /api/v1/auth/access-requests` `{company, email, note, captcha_token?}`
  (public, registration rate limit) answers 202 with one message for every
  accepted submission. Over the per-address limit (3 an hour, the IP kept only
  as a hash) or the per-domain limit (5 a day), or from a disposable-address
  service, the request is dropped silently, so the answer reveals nothing.
  Closed (`self_service`, or requests off): 403 `SIGNUP_NOT_AVAILABLE`.
- With SMTP, the request waits as `unconfirmed` until the requester opens the
  emailed link (`/request-access/confirm#token=…`; the token travels in the
  fragment and then in the body of `POST /auth/access-requests/confirm`,
  single use, 24 hours). Without SMTP it is `pending` at once.
- Console > Organizations > Access requests (any admin reads;
  **ops_admin+** decides, admin-audited `access_request.approve` /
  `access_request.reject`): **Approve** creates the organization with the
  requester as owner through the same creator as "Register organization" (a
  new account gets the one-time set-password link) and only for a confirmed
  request; two administrators approving at once create one organization. An
  email that already has an account becomes owner only when the requester
  confirmed the address (without SMTP nothing is confirmed, so the approval is
  refused with 409); that account is emailed that the request was approved.
  A requester with no account (the usual case) is not mistaken for the
  approving administrator: the self-approval check treats "no such account"
  as a different person. Any other failure leaves the request pending and the
  dialog says so.
  **Reject** sends a neutral email to a confirmed requester.
- Retention (`access-request-retention` controller, hourly): unconfirmed
  requests are deleted after 24 hours, decided ones after 90 days.
- CAPTCHA: `CAPTCHA_TURNSTILE_SECRET` makes the API require a Cloudflare
  Turnstile token on request-access submissions **and on self-service
  registration** (`POST /auth/register`, `captcha_token`, checked before the
  account lookup, 400 `CAPTCHA_FAILED`). `CAPTCHA_TURNSTILE_SITE_KEY` is
  published as `captcha_site_key` on `/auth/providers`, and the register and
  request-access forms render the check when it is set. The two variables
  must be set together; the server refuses to start with only one. The web
  CSP allows `frame-src https://challenges.cloudflare.com` for the widget.
  Set both whenever self-service sign-up is on in production.

### Invitation tokens stay out of URLs

The invitation token is a bearer credential (whoever holds it can see and
decline the invitation; accepting also needs the invited email). It never
appears in a URL a server or proxy records (RFC-041 §3.2 P4):

- The emailed link is `{APP_URL}/invitations#token=...`. A fragment is never
  sent to a server or put in a `Referer`. The web page reads it, keeps it in the
  tab's `sessionStorage` (so it survives the trip through `/login` or
  `/register?returnTo=/invitations`), and removes it from the address bar and
  history with `history.replaceState`.
- The API takes the token in the JSON body: `POST /api/v1/invitations/lookup`,
  `/accept`, `/accept-with-refresh` and `/decline`.
- When the organization needs a second factor from the person (2FA by role
  with effective privilege, `allowed_with_mfa` for a personal address, or a
  privileged outside member), `/accept-with-refresh` accepts the invitation and
  answers 403 `MFA_ENROLLMENT_REQUIRED`. The page then shows "You have joined
  {org}" and runs the sign-in's second-factor step in place:
  `POST /api/v1/auth/mfa/enroll/session` (authenticated by the refresh-token
  session, refresh token not spent) returns an enrollment challenge, or a
  verify challenge when a factor exists, with the names of the requiring
  organizations; `/auth/mfa/enroll/{start,confirm}` or `/auth/mfa/verify`
  complete it and sign the person in again with a session that proved the
  factor (an enrollment signs out every earlier session of the person,
  including the one that asked for the challenge). An enrollment challenge needs a session signed in within the last 15
  minutes (sign-up or sign-in, then accept); an older session gets 403
  `REAUTH_REQUIRED` and the web sends the person to the password sign-in, so a
  stolen refresh token alone cannot bind an authenticator. Verify challenges
  have no such limit. Sessions started through an identity provider get a clear refusal.
  The same endpoint serves a refused token refresh (`/two-factor-setup`). The
  sign-in offers enrollment under the same three policies
  (`mfaRequiringOrganizations`), so it never loops.
- Links sent before this change (`/invitations/{token}`) still work: the web
  page redirects them to the fragment form. The API aliases
  `/api/v1/invitations/{token}/...` answer with `Deprecation`/`Sunset`
  headers until 2027-01-15 and are counted in
  `deprecated_route_requests_total{plane="auth"}`.
- For those legacy paths, the API access log, HTTP metric labels and trace
  attributes record `/api/v1/invitations/{redacted}/...`
  (`middleware.RedactPath`), and the gateway's access log records
  `REDACTED`. No log line records a token or a token prefix.

### First owner (platform administrator)

The platform administrator only bootstraps organizations (owner decision
2026-10-02, RFC-022 revision 5). `POST /api/v1/admin/tenants/{tenantId}/users`
with `{"email": "...", "name": "..."}` (`role` may be omitted; anything but
`owner` is a 400) creates the owner of an organization that has no owner, and
answers 409 otherwise, also when the only owner is **suspended**: from then on
the owner and its administrators invite or create users. The account has no password until the owner sets one
through the one-time link. The link is emailed when the organization can send
email (tenant or system SMTP) and is then never in the response
(`email_failed: true` if the send failed — the owner uses forgot-password);
only when email cannot be sent is `setup_token` returned, once. The console
keeps the dialog with that link open until the administrator closes it, although
the organization has an owner from then on. The creation is
written to the organization's audit log as `user.created` by
a platform administrator, who is not named. The owner created with `POST /api/v1/admin/tenants`
follows the same delivery rule.

Nobody becomes an owner without their consent. For an owner email that
already has an account, the console creates the organization with no owner and
sends that account an [ownership invitation](organization-ownership-invitations.md):
the person becomes the owner only by accepting it in the app, with a recent
re-authentication. The only callers that may attach an existing account
directly are the operator CLI (`bootstrap-admin -org-*`, run by someone holding
the database credentials) and the approval of a confirmed access request; any
other caller is refused.

`bootstrap-admin -org-*` follows the delivery rule too, with one difference: when the send
fails it prints the link once on its standard output, with a warning that the
link is a secret. Whoever runs the command holds the database credentials and
could set any password anyway, and otherwise the new owner would have no link
until mail works. The link is never written to a log.

**Usable owner.** Owner recovery, the Organizations list (owner filter), the
Overview's "without owner" item and the Users tab all use one definition of
an owner who can act: an active membership of an account that is active and
not erased. Blocking an account (Users > Block) or erasing it therefore makes
its organizations count as "without owner", even though the
membership row still says active. The users response carries
`active_owner_count` for every console role, so a read-only administrator
(who gets no rows) sees the right notice.

**Owner recovery.** When every owner of an organization is suspended, blocked or erased, a
super admin can send `{"email": "...", "name": "...", "recovery": true}` to the
same endpoint to create a new owner (RFC-022 revision 7). It is refused with
403 for any other console role, with 409 while any owner is active, and with
400 when the organization cannot send email: the recovery link is **only
emailed, never returned**. The suspended owners are left as they are.
For 7 days after the platform blocked an owner who had used the account, the
recovery needs the approval of somebody else who was a platform owner before the
block (428, `organization.recover_owner`): of exactly this organization, new
address and block, read again when the owner is created. Somebody who was added,
promoted or reactivated after the block cannot approve it. When nobody can, it is refused with 409
`OWNER_BLOCKED_RECENTLY`, and `details.until` says until when. Blocking again starts
the time again; an account nobody ever used, or an owner the organization suspended
itself, does not count. The
request is audited as `organization.owner_recovery` in `admin_audit_logs` (high
severity, refusals included) and as `user.created` with `owner_recovery: true`
at critical severity in the organization's audit log.

### Running without email

Many self-hosted installations have no mail server (`email_delivery` false on
`GET /api/v1/auth/providers`, the session bootstrap and the console's
organization and user pages). Nothing is promised by email then, and every
flow has a hand-over path:

| Flow | Without email |
|---|---|
| Organization admin creates a user | The one-time set-password link is shown once to the administrator (`setup_token`); a new one from the Members page ("Get setup link"). |
| Organization invitation | The invitation link is shown to the inviter; the Members page says invitation emails are not sent and offers Copy link. |
| Console: new organization owner (new person) | The set-password link is shown once as the web app's address (`setup_url`); a lost or expired one is replaced with New setup link on the organization's Users tab. |
| Console: organization for an existing account | The ownership invitation is recorded as not sent; the console shows the accept address to hand over, and the person sees a banner after signing in ([ownership invitations](organization-ownership-invitations.md#running-without-email)). |
| Password reset | Forgot-password says reset by email is not available; a super admin copies a one-hour reset link from the user's page in the console (not in the first 7 days after email was turned off). |
| Email verification | A super admin marks the address verified from the user's page in the console. |

### Ownership transfer (RFC-095 §3.5)

The owner hands the organization to an existing member from Settings >
Members (Transfer ownership). The member must be an active person with
two-factor authentication on and not managed by another organization; an
outside member no organization manages becomes internal, after the owner
confirms it. The owner re-authenticates to ask and chooses what they become
(administrator by default, or member or viewer). The member accepts on the
Members page with their own re-authentication within 72 hours, or declines;
the owner can cancel until then. Accepting changes both memberships in one
transaction that ends with exactly one owner. Both people are emailed at each
step and the audit log records it. The owner can never be demoted, suspended
or offboarded any other way.

### Administrator-created accounts

Request: `{"email": "...", "name": "...", "role_ids": ["<rbac role id>", ...]}`.
Response (201):

```json
{
  "user": {"id": "...", "email": "...", "name": "..."},
  "membership_id": "...",
  "role": "viewer",
  "email_sent": false,
  "setup_token": "<only when not emailed>",
  "setup_expires_at": "2026-10-02T10:00:00Z"
}
```

The user opens `<UI>/set-password#token=<setup_token>&email=<address>` and chooses a password
(`POST /api/v1/auth/reset-password`). The link is single-use and expires after
24 hours; an administrator can issue a new one while the account is unused.
When the person signs in through the organization's SSO first, the link is
voided and the account gets no password by forgot-password either (unless it
owns that organization): see
[sso-authentication.md](sso-authentication.md#no-password-for-accounts-the-organizations-sso-manages).
Errors: 409 when the email already has an account (invite instead), 400 when
the domain is not allowed, 403 when granting roles the caller does not hold.

### Membership role from RBAC roles

`tenant_members.role` is copied into `user_roles` by a database trigger, so it
must never grant more than the roles given. It is derived from the granted
roles: `member` when they include the system member or admin role, otherwise
`viewer`. After the membership is created the granted roles replace the user's
role set exactly. The same applies to invitations (including ones created
before this rule).

### Password policy

A password that is set, reset or changed must be at least
`AUTH_PASSWORD_MIN_LENGTH` characters (default **12**), meet the composition
rules (`AUTH_PASSWORD_REQUIRE_*`), and must not be on the embedded list of the
most used breached passwords (`pkg/password/common.txt`, about 47,000 entries
from the SecLists Pwdb top 100k, matched case-insensitively, no network call).
Existing passwords are not re-checked; the sign-in form takes them as typed.

### Anti-enumeration on the public endpoints

No public sign-in endpoint tells an unauthenticated caller whether an email
has an account or an organization exists:

| Endpoint | Unknown and known answer the same way |
|---|---|
| `POST /auth/login` | 401 "invalid credentials" for an unknown email, a wrong password, a federated account and a locked one (the state is told only to the password holder); a dummy bcrypt runs on every refusal. With Turnstile keys, after 3 failed sign-ins from one client address in 15 minutes the next attempt from it answers 403 `CAPTCHA_REQUIRED` until a passing `captcha_token` is sent (counted per address, never per account, in Redis across replicas; the count only decays with its window, a success does not clear it, and an unreadable counter asks for the CAPTCHA) |
| `POST /auth/register` | 201 with the same body for a new and an existing email: no account id, the verification rule a new account would get, one message; the password policy is checked first for both; the verification email is sent after the response |
| `POST /auth/forgot-password` | 200 "if the email exists…"; the lookup, the token write and the email all run after the response; an SSO-managed account gets the same answer and no link |
| `GET /auth/sso/providers?org=` | 200 `{"providers":[]}` for an unknown organization, like one without SSO; the same provider query runs either way |
| `GET /auth/sso/{provider}/authorize?org=` | 404 "SSO provider not configured" for an unknown organization and a missing provider alike |
| `GET /auth/saml/{connection}/metadata` | SP metadata for any well-formed connection key, a UUID or a legacy key (it is built from the key and the deployment URL only) |
| `POST /auth/discover` | `{"next","org"}` for every email; `sso` + an opaque, expiring organization reference (never the slug) only for a domain an organization proved it owns and signs in to by SSO (sso-authentication.md, "Email-first sign-in") |
| `POST /auth/create-first-team`, `POST /tenants`, renaming the URL in the organization settings | a taken and a reserved organization URL get one answer, 409 `ORGANIZATION_URL_NOT_AVAILABLE` ("this URL is not available"), that does not echo the slug |
| `GET /auth/saml/{connection}/login`, `POST …/acs` | every failure redirects to `/login?error=saml` |

Tests: `tests/unit/auth_anti_enumeration_test.go`.

### Personal organization at sign-up

With `personal_organization` on (Console > System > Sign-up, "Create a
personal organization on sign-up"; it needs `self_service`, so `accounts:
open` and `SIGNUP_MODE=open`), a person who signs up with no other way in
gets their own organization, with them as owner, without the "create your
organization" step. Off by default; `SIGNUP_PERSONAL_ORGANIZATION=true` turns
it on in the policy stored at the first start (only under `SIGNUP_MODE=open`);
after that the console value wins.

- **Who gets one.** Only an account created by self-service sign-up (admission
  outcome `self_service`: password register or first social sign-in) while the
  switch is on is marked `pending` in `personal_organizations` (migration
  `20261118094017`). An account created by an invitation, an organization's
  SSO, a verified domain (`domain_account`), the console or SCIM is never
  marked.
- **When.** At the account's first sign-in (password or social) after its
  address is verified, before the second-factor step (a new organization asks
  its owner for a second factor, so the person enrols at that sign-in). A
  social sign-in makes it too: under a platform two-factor floor that covers
  owners (grace over) the organization refuses the session with
  `MFA_ENROLLMENT_REQUIRED`, which keeps the session; the person enrols a
  second factor in place (within 15 minutes of the sign-in, an older session
  gets `REAUTH_REQUIRED` and signs in again) and the session that step opens
  reaches the organization.
  A mark older than 30 days is no longer honored. Google
  and Microsoft addresses count as verified; a GitHub address only when GitHub
  marks it verified. `signup.Admit` with the intent `personal_organization`
  decides again at that moment: switch on and self-service in force, verified,
  no pending invitation, no organization SSO admits the identity, and no
  organization claims the address's domain (joinable, SSO required, closed to
  joining or blocking new organizations; rechecked inside the transaction),
  and not a disposable address.
- **Name and address.** "<Display name>'s organization" (in the person's
  language when they chose another one; the e-mail's local part when there is no
  display name), renameable later. The address (slug) is the name's ASCII
  letters and digits (at most 30) and a random 6-character suffix, so it says
  nothing about other organizations; a taken one is retried with another.
- **Defaults.** The same as create-first-team: the self-service starting
  limits, every module, the default settings of a new organization; the
  per-person cap (`orgs_per_user`) applies.
- **Once, even under concurrency.** One transaction locks the account's mark
  (`SELECT … FOR UPDATE`), re-checks membership, pending invitations and open
  ownership invitations, creates the organization, owner membership and owner
  role, and settles the mark (`created`). Two tabs or retries wait on the lock
  and then find it settled. An account that joined or created an organization
  another way first settles as `skipped`; a waiting invitation leaves it
  `pending` (if the person declines, a later sign-in can still make one). An
  organization made and later deleted is never made again.
- **Rate bounds.** At most 5 per client network prefix (/24, /48) and 50 per
  registrable e-mail domain in a rolling hour (the domain bound skips consumer
  mailbox providers such as gmail.com, listed in `pkg/emaildomain`), counted exactly under a
  transaction-scoped advisory lock. Above a bound nothing is made and the mark
  stays pending.
- **Never in the way.** Any refusal or error is logged and the sign-in goes
  on: the person lands on the normal onboarding with "create your
  organization".
- **Recorded.** `tenant.created` in the new organization's audit log
  (`via: personal_organization`) and an `organization_created` sign-up event
  with source `personal_organization` ("Created at sign-up" in Console >
  Sign-ups).
- **Turning it on or off** is a sign-up policy change like any other (super
  admin, authenticator code, critical admin audit row with the before and
  after values). It does not count as opening sign-up wider: it lets nobody in
  who could not already create an organization.

### Limits of a self-service organization

An organization a person creates themselves starts with the instance's
self-service default limits, which are empty (no limits) unless a super
admin sets them in Console > Settings > Limits. The same setting can cap how
many organizations one person may own (`orgs_per_user`, unlimited by
default); over it, `POST /api/v1/tenants` is refused with 403
`LIMIT_REACHED`. See `docs/architecture/limits.md`.

## Leaving and deleting (RFC-104)

### Leave an organization

`POST /api/v1/organization/leave` (any member, step-up, the organization of
the credential) runs the same offboarding an administrator runs: API keys
revoked, groups, grants, engagements and roles stripped, the membership kept
as a tombstone. The only active owner is refused (transfer ownership or
delete the organization first); someone who still owns assignable work is
refused with "ask an administrator to offboard you" (nothing is reassigned
without an administrator). Audited `member.left`; administrators notified.

Leaving is not a sign-out. That organization's access ends at once (the
membership is re-checked on every tenant request, token exchange and refresh,
and its permission and membership caches are dropped), and the sessions that
organization's identity provider signed in end with it. The person's other
sessions stay, also when no organization is left: the web opens the next
organization, or the account space (`/account/organizations`). Leaving the
organization that owns the person's e-mail domain still suspends the
memberships it vouched for elsewhere, without ending sessions.

### Delete my account

`DELETE /api/v1/me/account` (step-up) schedules the deletion
(`account_deletions`, migration 002812):

- refused (409 `SOLE_OWNER`, naming the organizations to the caller only)
  while the caller is the only active owner of an organization, and for a
  platform administrator account;
- every session ends and the account's API keys are revoked at once (keys do
  not come back on cancel). The connected applications (MCP) in every
  organization end too, as on a sign-out everywhere: the account and its
  memberships stay active through the grace period, so nothing else would
  stop them;
- **signing in again within 14 days cancels it** (password, social or SSO
  sign-in; `account.deletion_canceled`);
- after 14 days the `account-erase` controller offboards every membership
  (best effort: an owner among several, or someone who still owns work, keeps
  a disabled membership and the administrators are asked to reassign), then
  anonymises the account in one transaction: name "Deleted user #<hash>",
  an undeliverable unique email, password, second factor, federated
  identities, sessions, refresh tokens and API keys removed or revoked. The
  users row and every foreign key stay, so history remains readable.

The erasure claims the request first (`claimed_at`): a sign-in after the
claim no longer cancels it, and one before leaves nothing to claim. A failed
offboarding stops that account's erasure and the next run retries; a failed
session revoke at request time fails the request and undoes it. An owner
among several is offboarded too (the erasure runs only while another active
owner remains).

**What stays.** Audit rows keep the actor's name and email as they were
recorded (the audit trail is evidence; it is not rewritten). The users row
keeps its id so foreign keys and history stay valid.

`GET /api/v1/me/account/deletion` reports whether a deletion is pending.
Audited: `account.deletion_requested`, `account.deletion_canceled`,
`account.erased`.

## Data region (RFC-104)

`DEPLOYMENT_REGION` names the data region of the deployment (1-32 lowercase
letters, digits or hyphens; validated at start). Every organization created
here gets it in `tenants.region` (migration 002571), at insert, and keeps it
for its life: no update writes the column, and a later change of
`DEPLOYMENT_REGION` never moves an existing organization. Organizations from
before have no region. The region is shown on the create form
(`deployment_region` on `GET /auth/providers`) and in the organization's
settings (`region` on the organization). With a second region, each region
runs its own deployment; the selector appears only then.

## Organization access policy (Settings → Organization → Security, owner only)

### Who may be invited (`security.invitees`, RFC-095)

`any` (the default), `verified_domains` (the organization's verified
domains), or `allow_list` (verified domains plus `security.allowed_domains`).
It applies when an invitation is sent and again when it is accepted.
`allow_list` admits the organization's verified domains too: before this
setting, a non-empty `allowed_domains` admitted only the listed domains for
invitations. Verified domains are the organization's own, so this widens
nothing beyond its people; list them in `allowed_domains` as well to keep the
old behaviour obvious.

### Allowed email domains (`security.allowed_domains`)

Empty = no restriction. Otherwise the email's domain (after the last `@`,
case-insensitive, exact — `corp.com` does not admit `eu.corp.com`) must be in
the list for: administrator-created users, adding an existing user, SCIM
provisioning, and SSO just-in-time provisioning, and for invitations when
`security.invitees` is `allow_list` (an organization that set allowed domains
before `invitees` existed reads as `allow_list`). Existing members are not
removed when the list changes.

### Invitation lifecycle (RFC-095)

| Rule | |
|---|---|
| Token | 32 random bytes, stored hashed, in the URL fragment and request bodies only, bound to the invited address, 7 days, single use (acceptance updates only a row with `accepted_at IS NULL`) |
| Preview | `POST /api/v1/organization/invitations/preview {email, role_ids}` (owner or administrator with `members:invite`, the same requirements as creating one; the route takes the organization from the token) says, before sending, whether the policy allows it (reason code), whether the person is outside or personal, whether the roles need the inviter's step-up and the member's two-factor, whether an end of access is required, and whether they are already a member or invited. Nothing about other organizations |
| Resend | rotates the token; at most once every 10 minutes and 5 times per invitation (429 `INVITATION_RESEND_TOO_SOON`) |
| Cancel and decline | the row is kept as revoked (`revoked_at`): the token, the pending list and resend stop working; purged after 30 days. Removing a member revokes their pending invitations the same way |
| Daily invitation limit | counts every invitation created in the last 24 hours, revoked ones included |
| Per inviter | at most 50 invitations an hour (429 `INVITATIONS_RATE_LIMITED`) |
| Per organization | at most 500 open invitations, whoever sent them, or the organization's `open_invitations` limit set in the console (409 `INVITATIONS_TOO_MANY_OPEN` with the counts); accepted, expired and revoked ones do not count |
| Seats | checked when the invitation is created (members plus pending invitations) and again at acceptance |
| Pending list | shows `member_kind` (internal or external at creation), `privileged` (two-factor will be required), the end of access, the last send and the resend count |
| Acceptance | re-classifies the invitee and re-authorizes the invitation as the inviter (RFC-095 §3.2); both acceptance paths run the same code |


Teams: an invitation can add the person to up to 20 teams (data access), so
they do not join with no data. The inviter can add only teams they may add a
member to (a team carrying a privileged role needs the owner, with step-up),
and the check runs again at acceptance; a team carrying a role above member
counts toward the outside-member two-factor rule.

### IP allowlist (`security.ip_whitelist`)

Empty = no restriction. Otherwise every request made with a user's access token
or one of the organization's `oct_` API keys must come from a listed IP or CIDR,
or it gets `403 {"code":"IP_NOT_ALLOWED"}`. Applies to the organization in the
URL (`/api/v1/tenants/{tenant}/...`) or, elsewhere, the organization the token
or key belongs to. Changes take effect within 30 seconds on every API instance
(immediately on the one that saved them).

| Surface | Allowlist | Why |
|---|---|---|
| User sessions (REST, WebSocket upgrade) | enforced | the people the policy is for |
| `oct_` API keys on the tenant REST API | enforced | automation acting as a member |
| `oct_` API keys on `POST /api/v1/mcp` | enforced | same key, same policy as REST (23b S-H2) |
| Sensor keys (`/api/v2/sensor`) | not applied | sensors run in scan zones and customer networks; own enrollment, key and egress controls |
| SCIM (`/scim/v2`) | not applied | the caller is the organization's IdP (a SaaS whose egress is not the users' network); gating it would also block deprovisioning. The owner-minted SCIM token is the boundary |
| Inbound integration webhooks (Jira) | not applied | sent from the vendor's cloud, authenticated by the per-tenant webhook secret |
| Platform admin console, public routes, platform administrator | not applied | not an organization's members |

**Lockout guard.** Saving a non-empty list that does not contain your current IP
is refused with 400 `IP allowlist must include your current IP address (<ip>)`.
`GET /tenants/{tenant}/settings` returns the IP the server sees as
`security.current_ip`.

**Client IP.** The API uses the TCP peer, and honors `X-Real-IP` /
`X-Forwarded-For` only when the peer is in `SERVER_TRUSTED_PROXIES`
(`pkg/httpsec.ClientIP`, the one place that reads those headers). From a trusted
peer it walks `X-Forwarded-For` from the right, skipping entries that are
themselves trusted proxies, and takes the first untrusted one (entries left of
it were written by the client and are never believed). A well-formed
`X-Real-IP` is used only when `X-Forwarded-For` is absent, because a proxy that
ignores `X-Real-IP` (Caddy's `reverse_proxy` by default) passes the client's
value through. A trusted proxy must therefore set or append `X-Forwarded-For`,
and every proxy hop between the client and the API belongs in
`SERVER_TRUSTED_PROXIES`. When users reach the API through the UI's
Next.js proxy, the peer is the UI container, so:

1. put a reverse proxy in front of the UI that **overwrites** `X-Real-IP` and
   `X-Forwarded-For` with the real client address;
2. set `TRUST_PROXY_HEADERS=true` on the UI so its proxy forwards them;
3. set `SERVER_TRUSTED_PROXIES` on the API to the UI's (and the gateway's)
   own addresses.

**Behind the built-in gateway** the API needs only the gateway (and the UI) in
`SERVER_TRUSTED_PROXIES`. The gateway resolves the client itself, believing a
front proxy's header only when that proxy's address is in
`OPENCTEM_TRUSTED_PROXIES`: `X-Forwarded-For` read right to left by default, or
the header named in `OPENCTEM_CLIENT_IP_HEADERS` (`Cf-Connecting-Ip` behind a
Cloudflare Tunnel connector, whose edge sets it to the one visitor address).
It then overwrites both `X-Forwarded-For` and `X-Real-IP` with that one address
and drops `Cf-Connecting-Ip` / `True-Client-Ip`, so the API never sees the front
proxy's list. Passing that list on (with the front proxy's own address
appended, as a reverse proxy does by default) made the API, which does not
know the front proxy, record the proxy as the client of every request.

List addresses, not a whole container network: every host in a trusted range
can set the client address the API believes (login rate limits, audit
addresses, IP allowlists), including a sensor container running third-party
tools on the same network. The API logs a `SECURITY:` warning at startup, and
`server -check-config` prints one, for any `SERVER_TRUSTED_PROXIES` or
`SENSOR_MTLS_TRUSTED_PROXIES` range wider than 16 addresses (an IPv4 `/28`).
The shipped Compose file pins the gateway and web addresses on its fixed
subnet; give your containers fixed addresses the same way.

Without that, `current_ip` shows the UI container's address and the allowlist
cannot tell users apart. Never set `TRUST_PROXY_HEADERS=true` when browsers
reach the UI directly: they could then claim any IP.

**Recovery** (everyone locked out, e.g. the office IP changed): clear the list
in the database, then wait 30 seconds or restart the API:

```sql
UPDATE tenants
   SET settings = jsonb_set(settings, '{security,ip_whitelist}', '[]'::jsonb)
 WHERE slug = '<org-slug>';
```

## Configuration

| Setting | Default | Meaning |
|---------|---------|---------|
| `SIGNUP_MODE` | `disabled` | The sign-up **ceiling** (see [Sign-up ceiling](#sign-up-ceiling)): `disabled`, `domain` or `open`. Seeds the console policy on the first start; the policy in force never exceeds it. Anything else fails startup. |
| `SIGNUP_PERSONAL_ORGANIZATION` | `false` | First-start value of "Create a personal organization on sign-up" (only under `SIGNUP_MODE=open` when no policy is stored); afterwards the console value wins. |
| `SIGNUP_CAPTCHA` | — | `off-i-understand` accepts `SIGNUP_MODE=open` in production without Turnstile keys. |
| `SMTP_*`, `SMTP_BASE_URL` | — | When set, set-password links are emailed (`<SMTP_BASE_URL>/set-password#token=`). |
| `SERVER_TRUSTED_PROXIES` | empty | Peers whose forwarding headers are trusted (IP allowlist, rate limits, audit). Pin the proxies' addresses; a range wider than 16 addresses is warned about at startup. |

## Code map

| Piece | Where |
|-------|-------|
| Account provisioning service | `internal/app/tenant/user_provisioning.go` |
| Organization + owner (console and `bootstrap-admin`) | `internal/app/tenant/organization_creator.go`, `internal/adminbootstrap/organization.go` |
| Membership role derivation, exact role grant | `internal/app/accesscontrol/membership_role.go` |
| Domain / IP policy | `pkg/domain/tenant/security_policy.go` |
| IP allowlist middleware | `internal/infra/http/middleware/ip_allowlist.go` (wired in `routes/routes.go`, `routes/tenant.go`) |
| Registration gate | `AuthService.Register` / `pendingInvitationFor` (`internal/app/auth/service.go`) |
| Request access | `internal/app/accessrequest`, `pkg/domain/accessrequest`, `handler/access_request_handler.go`, `controller/access_request_retention.go` (migration 001380) |
| Sign-up feed and burst alerts | `internal/app/signupevent`, `pkg/domain/signupevent`, `internal/infra/postgres/signup_event_repository.go`, `handler/admin_signup_event_handler.go` (`docs/architecture/signup-activity.md`) |
| Sign-up policy | `internal/app/signup`, `pkg/domain/signup`, `internal/infra/postgres/signup_policy_repository.go`, `handler/admin_signup_handler.go` |
| Personal organization at sign-up | `internal/app/auth/personal_org.go`, `pkg/domain/tenant/personal_organization.go`, `internal/infra/postgres/personal_organization_repository.go` |
| SSO admission | `SSOService.jitProvisioningAllowed` (`internal/app/auth/sso.go`) |
| Set-password email | `EmailService.SendAccountSetupEmail`, template `account_setup` |
