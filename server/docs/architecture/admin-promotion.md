# Promoting an existing account to platform administrator

Status: implemented. Part of the platform console
([platform-console.md](platform-console.md)).

The default way to add a platform administrator is still a new, dedicated
account (`POST /api/v1/admin/administrators`): a fresh local account with no
password and a single-use set-password link sent to the address. Some
companies give each person one e-mail address only, so the dedicated path
cannot be used for them. Promotion is a second, guarded path that links an
account that already exists. It is never weaker than the dedicated path.

## Threat model

| Threat | Why it matters | Control |
| --- | --- | --- |
| Someone registered the address first (self-registration) and owns the account | The dedicated path refuses existing accounts for this reason | The address must be verified (only its inbox owner could do that), and acceptance needs the e-mailed single-use link, the account's own sign-in and a fresh two-step code. A registrant without the inbox cannot accept |
| A super admin's session is stolen and used to promote an attacker's account | One session must not be able to add an administrator alone | Super admin only (`admins.manage`), route step-up, a required reason, the four-eyes approval for a super admin role, the target must accept, and every other administrator is told at once |
| The everyday account is phished later | An everyday login is more exposed than a dedicated one | Console access still needs the console's own second factor; for a promoted administrator the identity provider's MFA claim never replaces it, the first console enrolment also needs a code from the account's own authenticator, and every console sign-in tells the other administrators |
| An organization's SSO reaches platform powers | Organization IdPs are controlled by tenants | Unchanged: the console never accepts an organization's SSO (only the local password or the platform's own identity provider, then the console second factor) |
| Inbox-only attacker races the first console enrolment (reset password, enrol the console factor first) | On the dedicated path whoever opens the set-password link first enrols | For a promoted administrator the first enrolment (and any enrolment after a credentials reset) needs a fresh code from the account's own authenticator, which an inbox-only attacker does not have |
| Break-glass account built on an everyday identity | Break-glass must stay local and independent of any IdP | Refused: `break_glass` is rejected on the promotion route and in the CLI, and a promoted administrator cannot be marked break-glass later (`PATCH /api/v1/admin/users/{id}`, 409) |
| User enumeration through the console | The console must not become an oracle for who has an account | The route is super admin only; the console already lists every user (`/api/v1/admin/platform-users`), so the answer reveals nothing new. The main-site routes answer the same 404 for "not yours", used, canceled and unknown |
| Organization data changes on promotion or demotion | Platform role must stay separate from tenant roles | Promotion and demotion touch only `admin_users` and `admin_promotions`; tenant memberships are never read or changed |

## Flow

1. A super admin opens New administrator. When the address already has an
   account the console offers "Promote existing account" (the dedicated path
   stays the first choice).
2. `POST /api/v1/admin/administrators/promotions` `{email, role, reason}`,
   route step-up `admin.promote`, permission `admins.manage`. A super admin
   role also needs another super admin's approval
   (`admin.promote_super_admin`, target `user:<id>`): an approval for a new
   dedicated account (`email:` target) never covers a promotion.
3. The service checks, and refuses in plain words when one fails: platform
   e-mail can be sent (the link must reach the inbox, it is never returned
   to the console), the account exists, can sign in, has a verified address,
   has two-step sign-in turned on, is not already an administrator and has no
   open promotion. It stores a pending `admin_promotions` row (only the
   SHA-256 of the token, expires after 72 hours), e-mails the link
   (`/admin-promotion#token=...` on the main site; the token sits in the
   fragment, which never reaches a server log) and writes
   `console.admin_promotion_requested` (high).
4. The person sees a notice in the app and the e-mail. The profile
   (`GET /api/v1/users/me`, also in the session bootstrap) carries
   `admin_promotion_expires_at` while one waits, so the notice costs no request of its own; it
   says only that an answer is waited for, never a role the account holds. On `/admin-promotion` they must be signed in to that
   account, then accept with a fresh authenticator code:
   `POST /api/v1/me/admin-promotion/accept` `{token, code}`. A password, a
   recovery code or the step-up window does not do. The token must match a
   pending, unexpired row of the signed-in account; anything else is 404.
   A wrong code answers 400 `INVALID_CODE` (not 401, which the web client
   would treat as an expired session) and counts toward the account lockout.
   The page opens without a session: it moves the token from the fragment to
   the tab's sessionStorage, removes the fragment, and offers to sign in, so
   the token survives the trip to `/login` and back. Reading the page or
   the profile never writes.
5. On acceptance the conditions are checked again and the row moves to
   `accepted` in one conditional update (`console.admin_promotion_accepted`,
   high). The main site never writes `admin_users`: on a split deployment
   only the console database role may. The console creates the
   administrator (`console.admin_promotion_linked`, high) the next time a
   console path runs for it: the account's first console sign-in (password
   or platform identity provider) or the administrators page. The row is
   claimed first (`linked_at`, one conditional update), so two console
   processes never create two administrators, and a removed administrator is
   never created again from the same acceptance. Declining (`/decline`) and
   cancelling by a super admin (`DELETE
   /api/v1/admin/administrators/promotions/{id}`, step-up) are audited too.
6. Expired promotions are marked `expired` and audited
   (`console.admin_promotion_expired`, high) by the sweep that runs at the
   start of every promotion call except a read; an expired row can never be accepted
   because acceptance checks `expires_at` in the same statement.
7. Every step (request, accept, decline, cancel, expiry) tells the other
   administrators (roster notice).

## Console sign-in of a promoted administrator

The console's sign-in model does not change: local password (or the platform
identity provider), then the console's own second factor. For an
administrator who came from a promotion:

- The first enrolment of the console authenticator also asks for a code from
  the account's own authenticator app (`account_code` on `/admin/auth/mfa`,
  `account_code_required` on the enrolment answer). It closes the race in
  which someone with only the inbox resets the password and enrols first.
- The identity provider's trusted ACR/AMR values never replace the console
  second factor.
- Every console sign-in tells the other administrators
  (`admin_promoted_sign_in`), like a break-glass sign-in.

Why not require a new local password at acceptance: the account may be an
SSO account with no password, and a forced password adds a credential
without adding a factor. The console already requires its own factor on
every session; binding its enrolment to the account's own factor gives the
stronger guarantee with no new credential.

## Demotion

Removing the administrator (`DELETE /api/v1/admin/users/{id}`, the existing
route with its approval for a super admin) deletes the `admin_users` row
only. The account stays a normal user with its organizations untouched. When
the administrator came from a promotion the handler also writes
`console.admin_demoted` (high) and the roster notice says the account went
back to a normal account.

## Command line

`bootstrap-admin promote -email -role -reason` is the host path, for a
console without platform e-mail. It checks the same conditions, stores the
pending row, prints the accept link once on the terminal and tells every
administrator. The person still accepts with their own sign-in and a fresh
code. `-break-glass` does not exist for it.

## Data

Database roles ([database-roles.md](../deployment/database-roles.md)): the
console role has full DML on `admin_promotions`; the app role reads it and
may change only `status` and `decided_at`. A tenant-plane injection can
therefore neither create a promotion nor link an administrator; an answer it
forged would still leave the console enrolment asking for a code from the
account's own authenticator.

`admin_promotions` (additive): `user_id`, `email`, `role`, `token_hash`
(unique), `reason` (not empty), `requested_by`, `status` (`pending`,
`accepted`, `declined`, `canceled`, `expired`), `admin_id` (set when the
console creates the administrator, `ON DELETE SET NULL`), `linked_at`,
`created_at`, `expires_at`, `decided_at`. At most one pending row per account (partial unique index).
An administrator is "promoted" while an accepted row points at it.
