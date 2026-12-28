# Authenticator setup keeps its code

- Status: Building
- Design: [two-factor authentication](../architecture/user-two-factor-authentication.md)

## Problem

A person who sets up two-factor sign-in scans the QR code, a second QR code appears, and the entry they scanned first
never matches again. Every start of the setup makes a new secret and forgets the one before. A start happens on every
page load: a reload, a phone browser that loads the tab again when the person comes back from the authenticator app, a
second tab, and also when the sign-in step expires after 5 minutes and the person enters the password again.

Solved when the same browser sees the same QR code until the setup is finished or given up.

## Requirements

- **R1.** A start by the browser that was already shown the pending secret, at most 15 minutes after it was last shown,
  answers with the same secret. This holds for the setup at sign-in, for the setup and the replacement on the account
  page, and for the platform console.
- **R2.** Any other start makes a new secret and the one before stops working: another browser, a missing or wrong
  proof, a pending secret older than 15 minutes, another account.
- **R3.** The proof is a setup token that only the browser that was shown the secret holds, in a cookie that scripts cannot
  read. The sign-in actions of the web never hand it to the page.
- **R4.** An active secret is never shown again. The start of an enrolment is refused once two-factor is on.
- **R5.** A pending secret is removed when it becomes active. For a first setup it can be confirmed for one hour after it
  was last shown, for a replacement for 15 minutes (as before).
- **R6.** Starting needs what it needed before (the challenge, the session, or the password and a code). Attempt
  limits, lockout, rate limits and the replay check do not change, and a start that shows the same secret counts as a start.
- **R7.** After a wrong code during a setup, the message says which entry to use when the app has more than one.
- **R8.** On a touch screen the setup offers a link that opens the authenticator app on the same device.

## Decisions

**The setup token is derived from the secret**: HMAC-SHA-256 with the secret as the key and a fixed label. The server
stores nothing new; it derives the token of the pending secret again and compares in constant time.

| Option | Why or why not |
|---|---|
| Show the pending secret to whoever starts again | Refused. Somebody who only knows the password could start the setup, read the secret, and wait for the person to confirm that same secret |
| A random value in a cookie, its hash stored beside the secret | Safe, but needs a column, and the hash and the secret must be kept in step |
| **A token derived from the secret (chosen)** | Only a browser that was shown the secret can hold it, so showing the secret again tells it nothing new. It ends with the secret it belongs to, and needs no migration |
| The secret itself in the cookie | Refused: a copied cookie would be the second factor. The token cannot be turned back into the secret (160 random bits) |

## Acceptance scenarios

1. **Reload** (R1): given a person who scanned the QR code at sign-in, when the page is loaded again and they sign in
   with the password again, then the same key is shown and the code of the first scan turns two-factor on.
2. **Expired step** (R1): given a setup whose sign-in step expired, when the person signs in again within 15 minutes, then
   the same key is shown.
3. **Another browser** (R2): given a setup started in one browser, when somebody starts it in another browser, then they
   get another secret, and a code of the first secret is refused.
4. **Wrong token** (R2): a missing token, an invented one, the token of another account or of an earlier secret gives a
   new secret.
5. **Too late** (R2, R5): after 15 minutes a start gives a new secret. A first setup is refused after one hour.
6. **Already on** (R4): a start with a sign-in step issued before two-factor was turned on is refused as expired. The old token
   gives nothing.
7. **Replacement** (R1, R4): started again in the same browser with the password and a code, the new secret stays the
   same and is never the active one.
8. **At the same moment** (R2, R4): a start that races another start or a confirmation never brings back a secret that is no longer pending.
9. **Console** (R1, R2, R4): an administrator who signs in again before the first code sees the same key in the same
   browser, and another one elsewhere.
10. **Wrong code** (R7) and **phone** (R8), in English and Vietnamese.

## Permissions and isolation

- Who: the person themself, as today. The factor belongs to an account, not to an organization, and every query is keyed by
  the authenticated account.
- What could be abused, and what stops it:

| Threat | Answer |
|---|---|
| Somebody who knows the password reads the secret the person is about to confirm | They have no token, so they get their own new secret, and the person's old one stops working, as today |
| Somebody plants the token of a secret they know in the person's browser, so that the person confirms it | With secure cookies the name has the `__Host-` prefix: no other host, subdomains included, can set it |
| A script on the page reads the token | `HttpOnly`. The cookie is also `Secure`, `SameSite=Strict` and lives 15 minutes |
| A copied cookie | Worth nothing without the password or session that a start needs, and nothing after the setup |
| The token or the secret in a log | Neither is logged. Answers that carry them are `no-store` |

- Audit: unchanged.

## Data

- Migration: none. `user_mfa.pending_created_at` now says when the pending secret was last shown.
- Existing data: a setup that is open during the upgrade gets a new secret at its next start, as today.

## Interface

- `POST /auth/mfa/enroll/start` takes an optional `setup_token` and answers one, for the web server.
- `POST /users/me/2fa/setup` and `POST /me/2fa/replacement/start` use the cookie `__Host-mfa_setup` (`mfa_setup`
  without secure cookies). The console uses `__Host-admin_mfa_setup` (`admin_mfa_setup`).
- Wrong code in a first setup: "That code is not valid. If your app has two entries for "{entry}", use the newest one and
  delete the older one." The entry is named as the app shows it. In a replacement the text only says to use the newest one: the
  older entry still signs the person in.
- Link: "Open in authenticator app".

## Out of scope

- Two tabs that start at the very same moment, before either has the cookie: the last one wins.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 (scenarios 1 to 4) | `TestAuthenticatorSetupKeepsItsCode_DB` (`internal/app/auth`), `TestMFAHandler_SetupTokenCookie` and `TestMFAHandler_EnrollmentStartSetupToken` (`tests/unit`), "setting up an authenticator" in `web/e2e/specs/58-sign-in-journeys.spec.ts` |
| R3 | `TestSetupToken` (`pkg/totp`), `mfa-setup-cookie.test.ts`, `proxy-mfa-setup-cookie.test.ts` |
| R4, R5 (scenarios 5, 6, 8) | `TestAuthenticatorSetupKeepsItsCode_DB` |
| R1, R4 (scenario 7) | `TestAuthenticatorSetupKeepsItsCode_DB`, `TestMFAHandler_SetupTokenCookie` |
| R6 | `TestAuthenticatorSetupKeepsItsCode_DB`, "a start still counts against the sign-in step" |
| R1, R2, R4 in the console (scenario 9) | `TestEnrolmentKeepsItsCode` (`internal/app/adminconsole`), `TestAdminConsoleLoginEndToEnd` (`tests/integration`), `admin-proxy.test.ts` |
| R7, R8 (scenario 10) | `mfa-step.setup.test.tsx`, `two-factor-card.test.tsx`, `authenticator-setup.test.tsx`, `admin-login.test.tsx` |
