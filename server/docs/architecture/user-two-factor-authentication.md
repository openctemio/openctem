# User two-factor authentication, sessions and My account

Design rationale: [RFC-024](../rfcs/RFC-024-user-two-factor-authentication.md).
Status: **shipped** for local-password users of organizations. The platform admin
console has its own TOTP (RFC-022) and does not use this.

## Login flow

```mermaid
sequenceDiagram
    autonumber
    participant W as Web (cookie mfa_challenge, HttpOnly, Strict, 5 min)
    box API /api/v1/auth
    participant A as AuthService loginMFAChallenge and mfa.go
    end
    participant DB as Postgres user_mfa, user_mfa_challenges, users
    W->>A: POST /login {email, password}
    A->>A: password ok, mfaRequirementFor - required now (grace excluded)?
    alt 2FA enabled
        A->>DB: challenge SHA-256, purpose verify, 5 min
        A-->>W: 200 mfa_required, mfa_token, mfa_purpose verify
        W->>A: POST /mfa/verify {mfa_token, code or recovery_code} (crossSite, 10/min per challenge, 30/min per IP)
        A->>A: TOTP SHA-1, 6 digits, 30 s, skew 1, AdvanceStep compare-and-set (replay)
    else required, not enrolled
        A->>DB: challenge, purpose enroll
        A-->>W: 200 mfa_required, mfa_purpose enroll
        W->>A: POST /mfa/enroll/start {mfa_token, setup_token from the cookie} - secret, otpauth_uri, setup_token
        W->>A: POST /mfa/enroll/confirm {mfa_token, code} - 10 recovery codes (bcrypt), audit auth.mfa_enabled via organization_policy
    end
    alt wrong code
        A->>DB: failed_login_attempts + 1 (lockout), challenge tries + 1 (burned at 5), audit auth.mfa_failed
        A-->>W: 401 MFA_CODE_INVALID, or 401 MFA_CHALLENGE_INVALID, or 403 ACCOUNT_LOCKED
    else accepted
        A->>A: completeLogin - same response as a password login, counter reset
        A-->>W: 200 + refresh_token and csrf_token cookies
    end
```

After a successful second step the response is the same as a plain password login, so
the client continues with `/auth/token` (tenant selection) as before.

The `mfa_token`:
- is 32 random bytes, hex-encoded, and is not a JWT. `UnifiedAuth` and the refresh-token
  validator both reject it (401).
- is stored only as SHA-256 in `user_mfa_challenges`.
- expires after 5 minutes, works once, and is burned after 5 wrong codes.
- is purpose-bound: a `verify` token cannot enroll, and an `enroll` token cannot verify.

### The same QR code until the setup is done

A page load, or a new sign-in after the 5-minute challenge expired, starts the setup again. The
browser that was already shown the pending secret gets **the same secret** for 15 minutes after it was
last shown, so the entry already scanned keeps working. Every other start makes a new secret and the one
before stops working ([spec](../specs/authenticator-setup-keeps-its-code.md)).

- The proof is a **setup token**: HMAC-SHA-256 keyed by the pending secret (`pkg/totp/setup_token.go`).
  Only a browser that was shown the secret has it, nothing extra is stored, and it ends with the secret.
  The password alone never shows a secret that somebody else is about to confirm.
- It lives in an HttpOnly, `SameSite=Strict` cookie: `__Host-mfa_setup` (`mfa_setup` without secure
  cookies). At sign-in the web server passes it in the request body; the page never gets it.
- The replacement of an authenticator works the same way and still needs the password and a code each time.
- Showing the same secret still counts as a start (challenge attempts, rate limits).
- An active secret is never shown again, and a start with an older challenge is refused once 2FA is on.
- A first setup can be confirmed for one hour after its secret was last shown, a replacement for 15 minutes.

Wrong codes are counted where they were typed. In a browser or network the person
has signed in from, they count with that place's wrong passwords. From any other
place they have one count for the whole account, separate from the count of wrong
passwords, which only somebody past the first step can reach. A signed-in
person's checks have their own count. After `AUTH_MAX_LOGIN_ATTEMPTS` a count
pauses for `AUTH_LOCKOUT_DURATION`, each further run of failures doubles the
pause up to 24 hours (`user.LockoutAfter`), and one run ages away for each 24
quiet hours ([sign-in counting](tenantless-account-space.md#flow)). A recovery
code is used up only by a try that is accepted. The
`/auth/mfa/*` routes have their own rate-limit buckets (10/min per challenge,
30/min per IP), counted in Redis so every API replica shares them (see
[Authentication rate limits](../redis-production-guide.md#authentication-rate-limits)).

## Self-service API (`/api/v1/users/me/...`)

| Method | Path | Body | Notes |
|---|---|---|---|
| GET | `/2fa` | | `{supported, enabled, enabled_at, recovery_codes_remaining, required_by_organization, grace_due_at, required_by:{organizations, platform}, can_turn_off}`. `required_by` names who requires the factor (in force or in grace); `can_turn_off` is false while anybody does or that could not be read. |
| POST | `/2fa/setup` | | Pending secret `{secret, otpauth_uri}`: the same one again in the same browser for 15 minutes, else a new one. 409 if already enabled. Changes nothing until enable. |
| POST | `/2fa/enable` | `{password, code}` | Needs the current password (a stolen session alone cannot bind an authenticator and lock the user out). Confirms the pending secret, returns 10 recovery codes, **signs out every other session**. |
| POST | `/2fa/disable` | `{password, code}` | `code` = TOTP or unused recovery code. **Refused** with 409 `MFA_REQUIRED_BY_POLICY` (details `{organizations, platform}`) while any organization the user belongs to, or the platform floor (also during its grace period), requires the factor; the policy is checked before the code, so a refusal never spends a recovery code, and an unreadable policy refuses. When allowed: **signs out every other session**, e-mails the user, answers `{message, other_sessions_ended: true}`. |
| POST | `/2fa/recovery-codes` | `{code}` | TOTP only. Replaces all codes, returns the new ones. |
| POST | `/change-password` | `{current_password, new_password}` | Keeps the current session, revokes the others immediately, e-mails the user. Password rate limiter; a wrong current password counts against the account lockout (as do wrong passwords on 2FA enable/disable, and wrong codes on 2FA disable, recovery-codes and the authenticator replacement start, each audited `auth.mfa_failed` with a `purpose`), and a locked account takes no guesses. |
| GET | `/sessions` | | `{sessions:[{id, ip_address, user_agent, created_at, last_activity_at, is_current}]}` |
| DELETE | `/sessions/{id}` | | Revoke one session (immediate). |
| DELETE | `/sessions` | | Revoke all except the current one (immediate). |

Moving the factor to a new authenticator lives under `/api/v1/me/2fa/replacement`:

| Method | Path | Body | Notes |
|---|---|---|---|
| POST | `/start` | `{password, code}` | `code` = current TOTP or unused recovery code (a lost phone). Returns the new authenticator's pending secret `{secret, otpauth_uri}`, the same one again in the same browser; the current authenticator keeps working. The way to change devices while the factor is required. |
| POST | `/complete` | `{code}` | A code from the new authenticator within 15 minutes of the start. Swaps the secret and replaces every recovery code in one transaction, returns `{recovery_codes, other_sessions_ended: true}`, **signs out every other session**. |

The mutating 2FA routes carry the CSRF check and an auth rate limiter (`setup`/`enable`:
5/min, `disable`/`recovery-codes`: 3/min per IP). Responses that contain secrets or
codes are sent with `Cache-Control: no-store`. Failed-attempt counters and the
password hash are written by targeted atomic updates (`RecordFailedLogin`,
`RecordSuccessfulLogin`, `UpdatePasswordHash`); the whole-row user update never
writes them, so parallel failures all count and a profile save cannot restore
an old password hash. A profile or preferences save from the account page writes
its own columns only (`UpdateProfile`, `UpdatePreferences`), so a save that read the
row before a reset link was used, or before the address was verified, cannot put the
used link back or undo the verification. A wrong code answers `400 MFA_CODE_INVALID`. Federated accounts get
`supported:false`, and the mutating calls return 400, except for the case below.

## Owners who sign in only through a company's identity provider

Such an owner has no password to prove who is asking. They can still set up an
authenticator:

- **Who.** An active owner of the organization, in a session that
  organization's own connection issued, with no password and no sign-in method
  of their own. `GET /users/me/2fa` answers `company_setup:true`.
- **Proof.** `POST /me/2fa/email-code` mails a 6-digit code to the
  account's own address (no address is typed): 10 minutes, 5 tries, 5 an hour
  and 10 a day, bound to the person, organization and session. It needs a
  sign-in at the provider within the last 10 minutes (`403 REAUTH_REQUIRED`).
  The code is in the mail's body only, never in the subject. Without mail the
  answer is `409 SETUP_CODE_NEEDED` with the reason, and a platform
  administrator issues a code (`POST /admin/platform-users/{user_id}/setup-code`,
  step-up, reason, audited, shown once, valid 1 hour, usable only in the owner's
  own session there). A console code may also be issued for an owner who has an
  authenticator (new phone, second organization): it replaces only the mailed
  code. The owner and the other owners are told. `setup` takes `email_code` or `setup_code` in place of
  the password; `enable` needs nothing more than the code from the new app.
- **Where it counts.** Only in the organizations listed in
  `user_mfa_organizations` (`user_mfa.organization_only`; no row means
  nowhere). Everywhere else the account behaves as if it had no authenticator: a
  demand stays a demand. A sign-in that used it records
  `sessions.second_step_limited`, which does not change if the authenticator
  later counts everywhere. Acts on the account itself are refused while the
  person also belongs to an organization where it does not count
  (`403 MFA_COUNTS_ELSEWHERE`), and it never opens the console. It counts
  everywhere once the person sets an authenticator up with their own password:
  replacing it is accepted with that password and a current or recovery code.
- **Step-up** (a recent code) is asked for the organization in use, and one
  made elsewhere, with the password, does not open it there.
- **When the provider authenticated.** A stated time older than 10 minutes
  answers `REAUTH_REQUIRED`; a provider that states no time at all answers
  `SETUP_CODE_NEEDED` with `not_confirmed` after a new sign-in.
- **A mail that could not be sent** counts towards the daily limit, not the
  hourly one.
- **Require single sign-on** counts such an owner as a way in only when the
  account has a password of its own. Only that switch is refused; the company
  sign-in stays usable.
- **Only the checked secret** becomes active; a secret written between the check
  and the activation does not.
- **A second organization.** Setup there, after the same proof, answers
  `{"existing":true}` without a secret; a code from the existing app adds the
  organization.
- **Never over an existing authenticator.** New phone: the proof code plus a
  recovery code or the old app (`/me/2fa/replacement/*`). With both lost, the
  console reset applies to these accounts.
- **Told.** Other sessions end, `auth.mfa_enabled` (`via`, `proof`), mail to
  the account, an in-app notice to the other owners.

## Organization policy ("Require MFA")

The platform also sets a floor that an organization can only raise, with a grace period and a factor required
before creating credentials: see [platform two-factor floor](two-factor-floor.md).

The setting is `tenant.settings.security.mfa_required`. Only the owner can change it,
through `PATCH /tenants/{t}/settings/security` (Settings → Organization → Security).

**Owners and administrators** (`mfa_required_for_admins`): the same rules apply,
but only to members whose role in the organization is owner or admin (the people
who can change it). It is **on for every organization created since it shipped**
(`tenantdom.NewTenantSettings`, written at creation); organizations created
before keep it off until an owner turns it on, so nobody is locked out by the
upgrade. `mfa_required` covers everyone, admins included. The creator of a new
organization (create-first-team) without 2FA gets the organization but no
access token: `403 MFA_ENROLLMENT_REQUIRED`, and the web sends them to sign in
again, which walks through enrollment. A platform-created organization's owner
enrolls at their first sign-in. The token-mint gate looks the role up in the
organization and fails closed when it cannot.

- Login: a member of any organization that requires 2FA, who has not enrolled, gets an
  enrollment challenge. They cannot get a session until they enroll. Completing the
  enrollment (`/auth/mfa/enroll/confirm`, from the sign-in or from an invitation)
  **signs out every earlier session of the user**, including the one that asked for
  the challenge in place, and opens a new one; the `auth.mfa_enabled` audit record
  carries `other_sessions_ended: true`. A password session passes the 2FA rule only
  because the user's factor is on, so a session opened before the factor existed must
  not survive it.
- Token mint (`/auth/token`, `/auth/refresh`): a password session of an unenrolled user
  gets `403 {code:"MFA_ENROLLMENT_REQUIRED"}` for a tenant that requires 2FA. The UI
  then signs the user out and back in, which leads to enrollment. A policy turned on
  mid-session therefore takes effect within one access-token lifetime (15 min default).
- A session issued by **this organization's own** SAML/OIDC provider passes: the
  organization chose that IdP, and it owns the second factor. With **"SSO must
  prove two-factor"** on (below), it passes only with the IdP's proof.
- Any other federated session — social OAuth (GitHub/Google/personal Microsoft),
  another organization's IdP, or an SSO session created before migration `000269`
  recorded the issuing organization — never went through our second step, so it
  gets `403 {code:"MFA_ENROLLMENT_REQUIRED"}` for an organization that requires
  2FA, enrolled or not. The user is never signed out for it: they keep an
  account-only token (account settings stay reachable) and take our second
  step. A social sign-in is a first factor like a password: the session step
  (`POST /auth/mfa/enroll/session`, within 15 minutes of signing in) enrolls
  or verifies in place, and every later social sign-in of an account with a
  factor, or of a member of an organization that requires one, asks for the
  code before any session is issued (the same challenge as a password
  sign-in). The session that step opens went through it and passes. A
  session from another organization's own IdP never satisfies this rule, not
  even after the step below: the user signs in with password and 2FA, or
  through this organization's IdP. Users and sessions are
  global, so without this a sign-in through organization B's IdP would get into
  organization A without A's 2FA. Organization B's IdP does not open
  organization A without 2FA either: when the account has its own password or
  factor, A refuses that session with `403 OWN_SIGN_IN_REQUIRED` whatever its
  2FA rule ([organization-settings.md](organization-settings.md#identity-provider-binding)).
  See `Session.FederatedFor` in
  [sso-authentication.md](sso-authentication.md#how-a-sessions-login-method-is-recorded).
- Owners and admins see each member's status in the members list
  (`GET /tenants/{t}/members?include=user` → `mfa_status`: `enabled`, `disabled` or
  `idp`). Other roles do not get the field.

### The account's own code in an organization's single sign-on session

Two rules ask the *member* for a second factor even when they come through the
organization's own provider: a personal address under `allowed_with_mfa`, and a
privileged member from outside. The provider's proof satisfies them. When it sent
none, `POST /auth/mfa/enroll/session` answers for such a session:

| The account | Answer |
|---|---|
| has two-factor on | a `verify` challenge; the code is typed in place |
| has a password, no two-factor | `400 MFA_FEDERATED_SESSION`: sign in once with the password and set it up |
| has neither | `400 MFA_NO_OWN_SIGN_IN`: an administrator has to help |

A provider's session never enrolls: that would let the provider bind an
authenticator to the account.

```mermaid
sequenceDiagram
    participant P as Person
    participant W as Web
    participant A as API
    P->>W: sign in through the organization's provider
    W->>A: open the organization
    A-->>W: 403 MFA_ENROLLMENT_REQUIRED (no proof)
    W->>A: POST /auth/mfa/enroll/session
    A-->>W: verify challenge tied to this session (5 minutes, single use)
    P->>W: code of the account's authenticator
    W->>A: POST /auth/mfa/verify
    A->>A: end the old session, open its successor<br/>(same provider, organization and end; own_factor_at = now)
    W->>A: open the organization
    A-->>W: tenant token
```

The successor keeps the method, the issuing organization, the provider's session
(its logout still finds it), and the start and end of the sign-in. It opens no
step-up window. `sessions.own_factor_at`
is the person's proof, not the provider's: it does not satisfy "SSO must prove
two-factor", another organization, or the owner SSO exception, and it stops counting
when the factor is turned off. A wrong code counts towards the account lockout
and is audited; a right one is audited as `auth.step_up` in the issuing
organization. The challenge has its own stored purpose (`verify_session`), so an
older server refuses it. Code: `internal/app/auth/own_factor.go`.

### "SSO must prove two-factor" (`sso_require_mfa_evidence`)

Design: research/232 D9, threat T17 (MFA bypass through federation). Off by
default. An owner turns it on (with step-up) under Settings → Security →
Authentication → Two-factor authentication.

When it is on, a member who must use 2FA (`mfa_required`, or
`mfa_required_for_admins` for an owner or admin) and who signs in through the
organization's **own** IdP gets a token only when that sign-in carried the
IdP's proof of a second factor:

- OIDC: the signature-verified id_token's `amr` contains `mfa` (RFC 8176). Entra
  sends `amr` only when the app registration asks for it
  ([configure-entraid.md](../how-to/configure-entraid.md#2-azure-portal-register-the-application));
- SAML: the validated assertion's `AuthnContextClassRef` is a multi-factor
  context (`internal/app/auth/mfa_evidence.go` lists them).

The proof is recorded on the session at sign-in (`sessions.mfa_evidence`) and
comes only from the signed token or assertion, never from userinfo. Without it,
token exchange and refresh answer `403 {code:"MFA_ENROLLMENT_REQUIRED"}` with a
message that names the identity provider. The client signs the user out, and
they sign in again through the IdP with multi-factor authentication. Turning the
switch on therefore ends own-IdP sessions without proof within one access-token
lifetime. Members outside the 2FA requirement are not affected. Turning it off
is graded High in the audit log, and the owners and administrators are told.
Lockout guard: a save that would newly make the switch refuse the saving
owner's own session (one through the organization's IdP without proof) is
refused with 400, because the owner could not get a token again to undo it and
the platform console does not manage this switch. The owner turns on MFA in the
IdP and signs in again first, or saves from a password session with 2FA.
The gate is `AuthService.enforceMFAPolicy` (`internal/app/auth/mfa.go`).

## Immediate session revocation

```
revoke (logout | DELETE /users/me/sessions[/{id}] | password change/reset | enable 2FA | suspension)
  → sessions.status = revoked, refresh tokens revoked              (Postgres, as before)
  → SET blacklist:session:<session_id> EX (access TTL + 1m)        (Redis, new)

every authenticated request
  → UnifiedAuth validates the JWT
  → EXISTS blacklist:session:<claims.session_id> ? 401 "Session has been revoked"
```

- Without Redis the check is off and access tokens expire naturally.
- A Redis error fails open (logged).

## Storage (migration 000228)

| Table | What | Protection |
|---|---|---|
| `user_mfa` | active + pending secret, `pending_created_at` (when the pending one was last shown), `enabled`, `enabled_at`, `last_used_step` | secret AES-256-GCM (`APP_ENCRYPTION_KEY`); `last_used_step` updated by compare-and-set (replay) |
| `user_mfa_recovery_codes` | 10 codes, `used_at` | bcrypt cost 10, consumed with `WHERE used_at IS NULL` |
| `user_mfa_challenges` | login challenges | SHA-256 token hash, `expires_at`, `attempts`, `consumed_at`; expired rows deleted by the hourly session cleanup |

All three tables cascade on user delete. They are per-user, not tenant data.

`user_mfa_organizations` (where an organization-only authenticator counts) and
`user_proof_codes` (mailed and console setup codes, stored as a keyed HMAC) cascade with
the account and the organization.

Without `APP_ENCRYPTION_KEY` (development only) the secret is stored as plaintext, as
integration credentials are.

## Audit and notifications

| Event | Audit action | E-mail (system SMTP) |
|---|---|---|
| 2FA turned on (self-service or forced enrollment) | `auth.mfa_enabled` (metadata `via`) | yes |
| 2FA turned off | `auth.mfa_disabled` (metadata `other_sessions_ended`) | yes |
| Turning 2FA off refused by policy | `auth.mfa_disabled`, result failure (metadata `required_by_organizations`, `required_by_platform`) | |
| Authenticator replaced | `auth.mfa_replaced` (metadata `other_sessions_ended`) | yes |
| 2FA reset by an organization owner/admin | `auth.mfa_reset` (high; actor, target user, metadata `membership_id`, `target_role`; in the caller's organization) | yes (same "turned off" notice) |
| Wrong second factor at login | `auth.mfa_failed` | |
| Recovery code used to sign in | `auth.mfa_recovery_code_used` (metadata `recovery_codes_remaining`) | yes |
| Recovery codes regenerated | `auth.mfa_recovery_codes_regenerated` | |
| Session signed out from My account | `auth.session_revoked` | |
| Password changed | `auth.password_changed` | yes (existing template) |
| First password set on an account that had already signed in | `auth.password_changed` (`via: setup`) | yes, and an in-app notice to the account |
| Setup code asked for by e-mail | `auth.setup_code_requested` (failure when the limit is reached or sending fails) | the code itself |
| Setup code issued by a platform administrator | `platform_user.setup_code_issued` | yes, to the owner and the other owners, with an in-app notice |

## Recovery

A user who lost their authenticator signs in with a recovery code, then replaces the
authenticator (**My account > Security > Replace authenticator**: password plus a
recovery code, then a code from the new app). Turning 2FA off and on again works only
when nobody requires the factor.

### Why turning off is refused while required

If an organization or the platform floor requires the factor, turning it off would leave
the account on password only until its open sessions expire (the requirement is checked
when a token is minted, not on every request). So the API refuses and names who
requires it, and the replacement flow covers the one legitimate need (a new device)
without a moment of being unprotected. Every change of factor (on from My account or
through a sign-in or invitation enrollment, off, replace, reset by an administrator or
the console) signs out the user's other sessions: a session opened before the change
must not outlive it. Regenerating the recovery codes is not a change of factor and
keeps the sessions.

If the recovery codes are also lost, an owner or administrator of their organization
resets it: **Settings > Members**, row menu **Reset 2FA**
(`POST /api/v1/tenants/{tenant}/members/{membershipId}/reset-2fa`,
`AuthService.ResetMemberMFA`). The reset deletes the factor and the recovery codes,
revokes every session of the user (with immediate access-token revocation), writes
`auth.mfa_reset` and e-mails the user. If the organization requires 2FA, the user's next
login forces enrollment again.

The factor belongs to the user account, not to one organization, so the rules are:

- the target must be a member of the caller's organization (404 otherwise);
- the caller must be an active owner or administrator there (route `RequireTeamAdmin`,
  re-checked live in the service);
- nobody resets their own factor here: that is the self-service disable, which needs the
  password and a code, so a hijacked admin session cannot strip its own second factor;
- an owner or administrator target needs an owner caller (the peer-administrator rule);
- **the same authority is required in every other organization the target belongs to**,
  active or suspended. An administrator of organization A cannot weaken the account of
  someone who is also a member, administrator or owner of organization B unless they hold
  the same authority in B; otherwise 403 tells them to ask an administrator there.

An operator can still delete the row directly as a last resort:
`DELETE FROM user_mfa WHERE user_id = '<uuid>';` (recovery codes cascade).

## Key files

- `pkg/totp/totp.go`: RFC 6238 implementation (shared with the admin console)
- `pkg/totp/setup_token.go`: which browser may see a pending secret again
- `pkg/domain/mfa/mfa.go`: entities and repository interface
- `internal/app/auth/mfa.go`: login integration, self-service operations, policy gate, revocation helper
- `internal/app/auth/service.go`: `Login` → `loginMFAChallenge` → `completeLogin`; `enforceMFAPolicy` in `ExchangeToken` / `RefreshToken`
- `internal/infra/postgres/user_mfa_repository.go`
- `internal/infra/redis/session_revocation.go`; `internal/infra/http/middleware/unified_auth.go` (`RevokedSessions`)
- `internal/infra/http/handler/local_auth_mfa_handler.go`; routes in `internal/infra/http/routes/auth.go`
- Tests: `tests/unit/auth_mfa_test.go`, `tests/unit/auth_mfa_handler_test.go`,
  `internal/app/auth/mfa_setup_token_db_test.go`
- UI: `web/src/app/(account)/account/security/page.tsx`, `src/features/account/`, `src/features/auth/components/mfa-step.tsx`,
  `src/components/security/authenticator-setup.tsx` (QR code, app link on touch screens, key)
