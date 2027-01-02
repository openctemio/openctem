# Platform console: its own service, site and plane

Design: [RFC-022](../rfcs/RFC-022-platform-admin-console.md), revisions 20
and 21. This page is how the platform administration console is built and
deployed today.

## Components

| Part | Where | What it does |
|------|-------|--------------|
| Console app | `web/console/` (Next.js), image `ghcr.io/openctemio/openctem-console` | The console's pages at the root of its site (`/`, `/login`, `/organizations`, `/users`, `/requests`, `/support`, `/scanning/…`, `/security/…`, `/system/…` for the settings pages, `/health`), its API proxy `/api/v1/admin/*` and `/api/health`. Shares `web/`'s packages and imports shared code from `web/src`; contains no tenant route. |
| Tenant web app | `web/src/` (Next.js), image `openctem-web` | No console route, page or client; refuses to proxy `/api/v1/admin` however the path is spelled. |
| Gateway console site | `server/deploy/gateway/admin/on.site` | `https://<host>:<OPENCTEM_ADMIN_PORT>` (port mode, default 8443) or `https://<OPENCTEM_ADMIN_HOST>` (host mode); admits only `OPENCTEM_ADMIN_ALLOWED_CIDRS`; proxies to `OPENCTEM_CONSOLE_UPSTREAM`. The main site answers 404 for `/api/v1/admin` (`admin/on.tenant`). |
| Console API listener | `ADMIN_LISTEN_ADDR` (Compose: `<api>:8081`) | Serves only `/api/v1/admin` and `/health`; the main listener answers 404 for the console API. |
| API planes | `OPENCTEM_PLANE=all\|tenant\|admin` | One image: `all` for self-host; `tenant` (no console routes, no console credentials, the background work) and `admin` (only the console API, console database role, no background work) for a hosted deployment. |
| Console database role | `DB_ADMIN_USER` ([database roles](../deployment/database-roles.md)) | Writes the administrators, console sessions and platform identity provider; the app role only reads them. |

The sensor protocol's internal mTLS listener is `api:9443`; sensors reach it
only through the gateway's port 443 (ALPN routing on that listener alone), so
port 8443 means only the console.

## Navigation

The sidebar (`web/console/src/features/admin-console/config/admin-nav.ts`,
also the command palette's index) groups the pages by what an operator is
doing, and ends with one Settings entry:

| Group | Pages |
|-------|-------|
| (top) | Overview |
| Customers | Organizations, Users, Requests, Sign-ups, Support access, Maintenance notices |
| Scanning | Platform sensors, Vulnerability data |
| System | System health (tabs: Summary with services, storage, backup, certificates, schema and version; Queues and sensors; Background jobs, the stopped or failing ones first), Software updates, Administrators, Roles, Sessions, Approvals, Activity |
| Settings | one entry; opens the settings rail |

On a settings page the sidebar shows the settings rail instead (sections with
`rail: 'settings'`), led by "Back to console" (the last console page outside
the rail, same-origin only). The rail is grouped by how often a setting is
needed:

| Rail group | Pages |
|------------|-------|
| Everyday | E-mail, Alerts, Sign-up, Social login, CAPTCHA, Limits, Two-factor, Leaked credentials, Scan approval, AI provider, AI applications |
| When needed | Administrator sign-in, Scan identification, Platform scanning, Private networks, Outbound connections, Legal and contact |
| Advanced | Content packs, Content catalog, Target mappings, Keys and certificates, All settings |

The palette lists them under "Settings › <group>".

The palette (Cmd/Ctrl+K, `features/admin-console/lib/console-search.ts`) finds
a page by its name and by its catalog words (`admin.nav.<id>.words`, in both
catalogs). The words follow the console's language: a Vietnamese word finds
nothing in the English console. A word typed without marks finds names with marks; a word
typed with marks finds only that word. Once something is typed it also lists a
few settings, each opening its page at that part, and four actions: create
organization, add sensor, show backup command, create backup codes. An action
opens its form or its place and never does the act itself. Settings and actions
appear only when the administrator may open the page, and the two that create
something only when a role can reach the permission.

A page whose address changed redirects from the old one
(`config/moved-addresses.ts`, read by `next.config.ts`):
`/system/threat-intel` is now `/system/vulnerability-data`. A redirect ships
only with the change that gives its target a place. A build extension's row
keeps working when it names an old section key, and may not take an address that
redirects.

The administrator's own security keys open from the sidebar footer, next to
their name (the palette still finds them). Pages are listed by the
administrator's own platform roles, not the session's acting ones: an owner
acting read-only sees every page, and a page that needs more shows "Elevate to
see this page" with the elevate dialog one click away (`RoleRequiredNotice`).
An administrator whose roles do not include it is told so; no retired tier
name is shown. The sidebar header and the elevation control name what the session
acts as in platform role words (`actingRoleLabel`). The API enforces the
acting permissions either way.

Elevation lives in the header row on every page: "Read-only" with an Elevate
button, or the acting role and its end time with "End now". The elevate dialog
asks for the role, the duration, the reason and the authenticator code in one
form; the code goes in the step-up header of `POST /admin/auth/elevate`, which
always needs a fresh proof: a new code, or a security-key answer given for this
action. The refusal of such an action names it (`details.action`); the console
sends the name with the security-key request, and the answer is recorded for
that action only, apart from the step-up window, for one use within a minute. A
refused code is shown under the code field. An administrator with a usable
security key may leave the code empty, and a console that accepts only
security keys shows no code field: the shared step-up dialog then asks for the
key. The audit row (`console.elevated`, written before the elevation is
granted) is unchanged.

### When the console asks for a code

The five-minute step-up window is the server's (`admin.StepUpWindow`): a form
saved on a window route needs no second code inside it. `GET
/api/v1/admin/auth/validate` answers `step_up_until` while the window is open,
and the console leaves the code field out of those forms until then. The field
is a matter of what is shown: `step_up_until` grants nothing, and when the
server refuses a save after all (the window ended, the session was locked or
stepped up elsewhere) the field comes back with everything typed kept. Actions
that need a proof for themselves (suspend and unsuspend, account recovery,
e-mail, sign-up and security-key settings, organization owner changes) always
show the field. So does every change to who is an administrator, what they
hold or how they sign in: creating or promoting an administrator, changing or
deleting one, resetting their credentials, the emergency-access test,
unbinding the identity provider, giving or taking a platform role and removing
a security key.

The reason of a change made just after unlocking starts with the unlock reason
and can be edited; the server still requires it. A reason an organization sees
is never filled in.

### One code to unlock and do one thing

An action started from its own button while the session is read-only asks once.
`POST /api/v1/admin/auth/elevate` takes an optional `confirm` object, `{action,
target, nonce}`: after the code (or key) is accepted and the `console.elevated`
row is written, the elevation and a confirmation of that action are stored
together. The confirmation is the same single-use, one-minute mark a per-action
step-up leaves, and it is also bound to the target and to the dialog: `nonce` is
a random value the console makes for each dialog and sends again with the act in
the `X-Admin-Confirm` header. The session keeps only its hash, and the audit log
records the request with the value redacted. That action on
that organization or account, with that value, spends it, once; a request
without the value is refused and leaves it. Locking, signing out and any newer
confirmation drop it. It does not pay for an owner recovery, which shares the
route of creating a first owner and asks for its own code. It is stored under
`unlock:<action>`, a name an API instance of an earlier version never asks for.

With a security key the request for the challenge
(`/auth/step-up/webauthn/options`) carries the same `confirm` with the value's
hash (`nonce_hash`). The server keeps it with the challenge, and the unlock that
follows must name the same action, target and dialog. A touch for a plain unlock
pays for a plain unlock only.

The server holds the list of what may be confirmed this way
(`routes/admin_confirmable.go`):

| Action | Target | Console dialog that uses it |
|---|---|---|
| `organization.suspend`, `organization.unsuspend` | organization id | suspend and lift |
| `organization.owner_create` | organization id | create first owner |
| `organization.owner_setup_link` | user id | new setup link |
| `platform_user.reset_link`, `platform_user.mark_verified` | user id | none: a read-only session cannot open the user's page |
| `settings.email` | `settings` | save the SMTP settings |

Any other action, a target of the wrong shape, or a role without the action's
permission is answered 400 and nothing is granted. Security keys, backup codes,
sign-up, sign-in and provider settings, removing a second factor, changing an
owner's address, deleting an organization and approving a second request keep
their own confirmation. The elevation record names the confirmed action and
target.

The console unlocks for 30 minutes with the smallest role of the
administrator's own that holds the permission.

The Overview's "Needs attention" list includes the installation's own state
from the Health page: a service that does not answer, content packs whose files
are missing (warning), a volume below 20%
(warning) or 10% (critical) free, a failed, stale or unreported backup, a
certificate close to expiry, and a newer release (a warning when it fixes
security advisories). It also lists background jobs that stopped or reported
errors since the server started, out-of-date vulnerability data and the sign-up
burst alerts of the last 24 hours (`security.signup_bursts_24h`).
The Overview opens with an Installation strip built from the same two reads
(`/overview`, `/system`; `lib/installation-health.ts`): services, storage
(the lowest volume), backups, platform sensors (linked to their page) and the
database schema, each a state in words with a link. "Needs attention" follows
as one compact list (volumes of one filesystem are one item; "No sensor is
online" when every connected sensor stopped reporting), then the customer
numbers. A page whose read needs a permission the session does
not act with does not send it and shows the elevation notice instead.

Every "Needs attention" row has a button whose words say where it leads ("See
scan runs", "Free space"), and it opens the place itself: a section or row of
the Health page, the certificate on Keys and trust, the shared sensors that are
not online (`/sensors?status=offline`), or the organizations whose automations
may not ask the AI (`/organizations?ai=refused`; `GET
/api/v1/admin/tenants?ai=refused` returns names and counts under the console's
organization read right, nothing from inside an organization). The Health page
says what to run on the server when a disk is low (`df -h`, `docker system
df`), when no good backup is reported (`./backup.sh backup` and a daily cron
line) and when the database schema is not the shipped one. It runs nothing
itself.
Suspending an organization and blocking an account (the console's kill
switches): [organization-suspension.md](organization-suspension.md).

Vulnerability data (Scanning > Vulnerability data) holds the feed cards, Feed
delivery (direct or relay, [feed-transfer.md](feed-transfer.md#relay-feeds-through-a-platform-sensor-no-outbound-access))
and, next to it, Vulnerability feed address: the release address and mirrors
(platform owner, fresh step-up and reason; locked while the server's
environment sets them), a test fetch that checks each address against the
signing root without importing, and, read only, the signing root (official or
custom, with its fingerprint) and whether a local feed folder is set
([feed-transfer.md](feed-transfer.md#feed-sources-in-the-console)). The card
shows the delivery mode; in relay mode the mirrors are marked as used in direct
mode only and the test fetch is off.

## Users and the content catalog

Customers > Users (`GET /api/v1/admin/platform-users`, operations admin and
up) lists every account newest first with state tabs (all, active, not
verified, locked, blocked, no MFA, platform admins) and their counts, an
optional search (email, name or id) and pagination. The list is the least
personal data that tells accounts apart: email, state flags, sign-in method,
number of organizations, last sign-in and creation date; the name, failed
sign-ins (the ones that still count, and when and why the last counted one
happened), block reason, memberships and sessions are on the account's page,
whose viewing is audited ([a person cannot sign in](../how-to/a-person-cannot-sign-in.md)). Every list view writes an admin audit row
(`platform_user.list`, with the state, search and page).

When the search is one whole email address, the list answer also carries `sign_in`: why this address cannot sign in. The
account's page carries the same. The cause comes from the account as it is now; the refused tries that leave nothing on an
account come from `refused_sign_ins`, a small table with a keyed hash of the address, a row per address, reason and UTC
day, a daily cap and 30 days of rows ([spec](../specs/refused-sign-ins-stay-visible.md)). A sign-in only notes the try in
memory (`internal/app/refusedsignin`); it is written a few seconds later, and at a stop. No organization route reads it.
The Users page shows it in a box above the table, and the account's page above the details.

### Accounts on a server that cannot send email

`GET /api/v1/auth/providers` reports `email_delivery` (SMTP is configured).
When it is false the sign-in pages say so instead of promising an email, and
the console offers these super admin actions on a user's page, each with a
reason, a fresh step-up (a new code or a security-key confirmation spent by
that action, never the five-minute step-up window; the refusal carries
`details.every_time`, and the dialog then does not promise five minutes) and an
admin audit row:

| Action | Route | Rules |
|---|---|---|
| Copy reset link | `POST /api/v1/admin/platform-users/{id}/reset-link` | local accounts only; refused (`EMAIL_AVAILABLE`) while email works, and for 7 days after email was turned off (409); one-hour link, returned once with `Cache-Control: no-store`, stored only as a hash, never written to the audit row or the logs; a new link replaces the old one; following it does not bypass the account's second factor |
| Mark email verified | `POST .../mark-verified` | unverified local accounts, only while email does not work |
| New setup link (organization Users tab) | `POST /api/v1/admin/platform-users/{id}/setup-link` with `organization_id` | ops_admin and up (`platform.tenants.owner_bootstrap`, the permission that created that owner), fresh step-up; only an organization's new owner who never set a password and belongs to no other organization (404 for another organization's account), while nobody else has used the organization (409 `ORGANIZATION_IN_USE`); 24-hour set-password link returned once as `setup_url`, `no-store`, stored only as a hash, never in the audit row or the logs; a new link replaces the old one; refused (`EMAIL_AVAILABLE`) while email works ([ownership invitations](organization-ownership-invitations.md#running-without-email)) |
| Reset two-factor | `POST .../mfa/reset` | needs a second super admin's approval of that exact account (four-eyes, `user.reset_mfa`); removes the factor and recovery codes, ends every session, tells the user by email when email works; platform administrator accounts are refused |

The link is a bearer secret: hand it over on a channel you trust. Organization
invitations have the same fallback: `POST /api/v1/tenants/{tenant}/invitations/{id}/link`
rotates the token and returns the new one once (no email; `members:invite`,
and a recent re-authentication for a privileged invitation), and `.../renew`
does the same for an expired invitation with a new seven-day lifetime. Both
are audited (`invitation.link_regenerated`, `invitation.renewed`).
`POST /api/v1/auth/resend-verification` always answers 202 with the same body
and sends at most one verification email per address every two minutes.

Scanning > Content catalog (`/api/v1/admin/content-catalog`, any role reads)
shows the instance catalog organizations install from: its trust state (the
trust roots come from `CONTENT_TRUST_ROOT_KEY_IDS` on the server and are shown
read-only: a console session cannot trust new content), its packages and
versions, and the actions a super admin takes with a reason and a step-up:
import a signed bundle, publish an instance package, revoke a version. The
listing reads the instance catalog only, never an organization's private
packages or installations. The program feed admin routes were removed
(no console page used them).

## Keys and certificates

Settings > Advanced > Keys and certificates (`GET /api/v1/admin/keys`, any role holding
`platform.settings.read`, `internal/app/keyinventory`) lists the
installation's keys, certificates and signature roots, read-only: the job
signer's keys and root, the sensor CA, the platform CA, the pairing and
content signing keys, the template keys, the organizations' SAML
certificates, the encryption and fingerprint keys and the keys derived from
the encryption key. Each row shows what it is for in plain words, where it
comes from (generated, set on the server, set in a console, derived from the
encryption key), its expiry and a status (healthy, expires soon, expired,
unknown); the detail overlay adds the algorithm, public key ids or
fingerprints, the server setting and how many sensors follow it. The
encryption key, the fingerprint key and the leaked-credential key show a lock
and the reason they are never rotated. No key material or secret value is
ever returned. A link that names an entry (`/system/keys-and-trust#sensor_ca`)
opens its detail. Rotate and revoke actions are planned. Design and the full
list: [keys-and-trust.md](keys-and-trust.md).

## Configuration page

Settings > Configuration (`GET /api/v1/admin/configuration`, any role,
`internal/app/configoverview`) lists the operator settings: the ones the
console manages (applied without a restart, with who changed them and when,
and a link to the page that changes them) and the main server settings
(environment or installer, restart needed), each with its source: set in the
console, set on the server, or the built-in default. A secret (CAPTCHA keys,
AI provider keys, the audit stream address) is reported only as set or not
set. Where the environment value bounds a console setting (`SIGNUP_MODE`,
`VERSION_CHECK_ENABLED=false`) the row says so: the console may tighten it,
never loosen it. Where a set environment variable pins a console setting
(the CAPTCHA keys, the deployment region, the platform AI keys) the row says
"locked by the server configuration" and names it. Rows marked "Moving to the
console" are server settings planned to become console settings.

What stays on the server by design: database and Redis credentials, the
encryption, fingerprint and session keys, listen addresses, trusted proxies,
the console's allowed networks (a ceiling), the API plane, trust roots of
signed content and sensor certificates, the storage backend, the admin audit
stream and retention, backups and the host firewall. A stolen console
session must not be able to read a secret, redirect evidence or audit, or
widen who can reach the console.

## Settings moved from the environment

Every settings form saves from the shared `SettingsSaveBar`
(`web/src/features/shared`): it shows with the first unsaved change (Discard,
Save changes, Ctrl+S), asks before leaving the page with unsaved changes, and
its Save opens the form's confirmation (reason, and the code where the
setting needs one). Discard restores the values last read from the API.

These settings used to need a server edit and a restart; they are now
console settings (RFC-079), stored in `platform_settings`, read through a
15-second cache so a change applies on every replica without a restart
(`internal/app/consolesetting`). Secrets are encrypted with
`APP_ENCRYPTION_KEY` and write-only: reads say "set" and who changed them
when, never the value, and neither the audit log nor the notice carries it.
Guarded settings need a super admin, a fresh confirmation (a code or a
security key, never the step-up window), a reason, a critical admin audit row
with the old and new values, and a notice to every administrator (e-mail and
the alert webhook).

| Setting | Page | API | Environment | Guard |
|---|---|---|---|---|
| CAPTCHA (Turnstile site key and secret), with "check the secret key" | Settings > CAPTCHA | `/admin/settings/captcha`, `/verify` | `CAPTCHA_TURNSTILE_SECRET` + `_SITE_KEY` lock it | guarded |
| Deployment region, once, before the first organization (the platform's system tenant does not count) | Settings > Configuration | `/admin/settings/region` | `DEPLOYMENT_REGION` locks it | guarded; immutable once set |
| Default storage quota per organization (an organization's `storage_mb` limit wins; 0 = no quota) | Settings > Limits | `/admin/settings/storage-quota` | `STORAGE_TENANT_QUOTA_MB` is the default until the console stores one | super admin + step-up, audited |
| The scan identification markers every organization's scan jobs carry: a User-Agent and up to 4 request headers, each optionally enforced (no organization, program or sensor-local layer replaces it); organizations add their own over them ([scan identification](scan-identification.md)) | System > Scan identification | `/admin/settings/scan-identification` | none | step-up and a reason, audited, every administrator notified |
| Alert webhook (HTTPS only, SSRF-guarded, optional HMAC signature) | Settings > Alerts | `/admin/settings/alerts`, `/test` | none (the kit's host probes stay host-side) | guarded; the previous receiver is told first |
| State and last result of every alert destination (e-mail, webhook), "send test", and the answer to "Did you see the test message?" | Settings > Alerts | `/admin/alert-destinations`, `/{id}/test`, `/{id}/seen` | none | any administrator reads; test and answer: super admin, both audited |
| Platform AI provider (Claude, OpenAI, Gemini or an OpenAI-compatible server with a base URL), model and key, a toggle to allow a private-network server, a model allow-list, off by default, with "test the key" | Settings > AI provider | `/admin/settings/ai`, `/test` | any of `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` locks it | guarded |
| Whether the platform's AI model is internal and who runs it (off by default; lets each organization choose to send it real data; another address ends it) | Settings > AI provider | `/admin/settings/ai/internal` | not available while the environment pins the provider | guarded (fresh step-up, reason, critical audit, notice) |
| Whether organizations may use their own AI provider and key (on by default; off stops every own provider at its next call, no fall back to the platform key) | Settings > AI provider | `/admin/settings/ai/org-policy` | not locked by the environment | guarded (fresh step-up, reason, critical audit, notice) |

How each applies without a restart:

- CAPTCHA: one verifier (`platformcaptcha.Service`) serves registration,
  request access and the tenant and console sign-ins; it is asked only while
  keys are configured. A stored secret that no longer decrypts keeps the
  CAPTCHA on and refuses every token (fail closed). A new secret is checked
  with the CAPTCHA service (over the guarded outbound client) before it is
  saved: a secret the service does not know is refused; when the service
  cannot be reached the administrator has to save it on purpose
  (`save_unchecked`), and the audit entry keeps `secret_check:
  unreachable`. The site key cannot be checked by the server. When the check
  does not load in the browser, the sign-in keeps refusing and says so; the
  failures that ask for it are forgotten after 15 minutes. An administrator
  who is still signed in can remove both keys at any time. In production with
  `SIGNUP_MODE=open` and no `SIGNUP_CAPTCHA` waiver, open sign-up is closed
  at runtime until a CAPTCHA is configured (it used to refuse to start).
- Region: new organizations read it at creation; the insert also reads the
  stored value itself, so another replica's stale cache cannot create an
  organization without it. Setting it holds a lock on the organization table,
  so a concurrent organization creation cannot slip in.
- Storage quota: checked per upload; an unreadable quota refuses the upload.
- Alert webhook: the system watch and the setting notices fan out to e-mail
  and the webhook. The address is treated as a credential (only its host is
  shown); delivery never follows the address into a log or error.
- Alert destinations (`internal/app/platformalert`, `destinations.go`): one
  sender for both, which keeps the outcome of every message as a fixed word
  (never the receiver's text) in the platform setting `alerts.destinations`.
  A destination is *working* once an administrator said that they saw a test,
  *not confirmed* before, and *broken* after 3 failures in a row, one hour
  without success, a first message that failed, or the answer "not seen". A
  new address (webhook address, or mail server, user and sender) starts
  again. When none works the console says that alerts reach nobody: in "Needs
  attention" on Overview, as each destination's state on the Alerts page, and as
  a mark in the header of every other page ([specification](../specs/alerts-and-incidents.md)).
- AI provider: the AI client reads the console provider per request when no
  environment key is set; platform mode is refused with a clear message
  (`AI_PLATFORM_NOT_CONFIGURED`) until a provider is on. A provider sends
  nothing by itself: each organization turns AI triage on in Settings > AI
  ([AI triage](ai-triage.md)).

## Installer settings

The same four settings in every installer (Compose and `setup.sh`, the Helm
chart, the Ansible kit): mode (`port` | `host` | `off`), host name, port
(default 8443) and client networks (private by default). Compose adds where
the console port is published (`OPENCTEM_ADMIN_BIND`, loopback by default). Host mode is the
recommended production setup. Details: [Docker deployment](../deployment/docker.md#platform-console).

## Sign-in, elevation and break-glass flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Console browser (own site, ADMIN_LISTEN_ADDR)
    box API, admin plane
    participant H as AdminConsoleHandler
    participant S as adminconsole.Service
    participant L as admin_audit_logs (hash-chained)
    end
    participant DB as Postgres users, admin_users, admin_sessions
    B->>H: POST /api/v1/admin/auth/login {email, password} (crossSite, 5/min, CAPTCHA after 3 failures per IP in 15 min)
    H->>S: Start - same password and lockout counter as the account
    alt unknown, wrong, not an administrator, inactive, locked, IdP required (non break-glass)
        S-->>B: 401 Wrong email or password, audit console.login_failed
    else
        S-->>B: cookie admin_mfa (HttpOnly, Strict, path /api/v1/admin/auth, 5 min), methods
        B->>H: POST /admin/auth/mfa {code} or WebAuthn assertion (403 WEBAUTHN_REQUIRED by policy)
        S->>DB: openVerifiedSession - 8 h, 15 min idle, at most 3, cookies admin_session + admin_csrf
        S->>L: console.login, or console.break_glass_sign_in (high) and an alert to the other administrators
    end
    B->>H: POST /admin/auth/elevate {role, reason, 15-60 min} (freshStepUpOpensWindow)
    H->>L: console.elevated first, 503 AUDIT_UNAVAILABLE when it cannot be written
    B->>H: any write (X-Admin-Step-Up when the route needs it)
    H->>L: admin.write_started, then the handler, four-eyes routes answer 428 SECOND_APPROVAL_REQUIRED
```

Break-glass accounts come only from the `bootstrap-admin` CLI
(`internal/tools/bootstrapadmin`, `internal/adminbootstrap`): `-email` makes
the primary super administrator, and `-backup-email` (or an explicit
`-no-backup`) a break-glass super administrator with its own `users` row and
a 16-character temporary password; one-time credentials print only to a
terminal (`-print-secrets` otherwise). A break-glass account keeps the
password path when an IdP is required, still needs its second factor, cannot
sign in on the main site (`platform_admin_gate.go`, also refused at refresh
and token exchange), cannot join an organization (409
`ACCOUNT_CANNOT_JOIN_ORGANIZATION`) and cannot approve a four-eyes request.
Other administrators may also be members on the main site (one identity);
only break-glass accounts are console-only.

At the first console enrolment the same browser is shown the same QR code for
15 minutes, also after signing in again; another browser gets a new one
([how](user-two-factor-authentication.md#the-same-qr-code-until-the-setup-is-done)).
The console's cookie is `__Host-admin_mfa_setup`.

A new administrator gets a new, dedicated account by default. For a person
whose only e-mail already has an account, a super admin can instead promote
that account: the account must have two-step sign-in on and accept with its
own sign-in and a fresh code, its first console enrolment also asks that
code, and each of its console sign-ins is announced. It can never be a
break-glass account. Design and threat model:
[admin-promotion.md](admin-promotion.md).

## Security controls

- Separate origin and process: the browser keeps tenant pages from reading
  console responses; the console bundle holds no tenant code and the tenant
  bundle no console code (ESLint import rules, `web/console/src/__tests__/app-split.test.ts`).
- Strict console headers: a nonce CSP with `frame-ancestors 'none'`,
  `base-uri 'none'`, `form-action 'self'`, `connect-src 'self'` and no
  third-party script; COOP and CORP `same-origin`; `Origin-Agent-Cluster`;
  `Referrer-Policy: no-referrer`; `Cache-Control: no-store`.
- CSRF: every write must carry the console's own `Origin` and its token,
  which is bound to the session (HMAC of the session secret under a key
  derived from `AUTH_JWT_SECRET`) and kept only in memory by the console.
- Pre-session cookie: the console's page cookie for the sign-in steps is
  `console_csrf`, not the tenant site's `csrf_token`: cookies ignore ports,
  so in port mode the two sites would otherwise overwrite each other's token.
  The console proxy refuses a sign-in step that echoes only `csrf_token`.
- Sessions: at most three verified sessions per administrator (opening a
  fourth ends the oldest and writes `console.session_evicted`);
  server-side, 15 minutes idle, 8 hours at most; the console's own
  sign-in and second factor (TOTP or security keys), step-up on protected
  actions, time-boxed elevation, the append-only hash-chained audit log.
  Reads the console makes on its own (page refreshes while nobody uses the
  tab) carry `X-Admin-Background: 1` and do not count as activity, so an
  unattended tab signs out after the idle timeout. A password reset or
  change, or a two-step reset, of the administrator's account ends its
  console sessions.
- Second-factor lockout: every refused code, security-key assertion or
  recovery code (at sign-in and at step-up) counts in the database
  (`failed_login_count + 1` in one statement, `AdminRepository.RecordFailedLogin`);
  the tenth locks the administrator for 30 minutes and ends their console
  sessions. Concurrent failures each count, and the counter writes only the
  lockout columns: a sign-in never writes back the administrator row it read,
  so a role or active-state change made by another administrator during the
  request is kept. A completed sign-in clears the counter the same way
  (`ResetFailedLogins`).
- Write-ahead audit: before any console write runs (any non-read request of
  an authenticated administrator, whatever role the session currently acts
  as: an unelevated super administrator acts as read-only, and their
  elevation, factor and password writes are the ones that matter most), the
  API writes one `admin.write_started` row (method, path, redacted body) in
  the request. If that row cannot be written the request is refused with 503
  `AUDIT_UNAVAILABLE` and nothing changes. Elevating a session writes its
  `console.elevated` row first and grants the elevation only after the row is
  stored; with the audit log unavailable the elevation is refused with the
  same 503 and the session stays read-only; the per-route outcome rows are
  written as before. The off-box audit stream is an extension feature
  (see the audit hash chain doc); a build that has it refuses to start with
  `MANAGED_SERVICE=true` in production and no stream configured. Request
  bodies are redacted by key: any key ending in `secret`, `password`, `_key`
  or `_token` (any case), and `code`, `totp`, `recovery_code`,
  `recovery_codes`. An address (a key `url`, ending in `url`, or naming a
  webhook) keeps only its scheme and host: a webhook path or query works as
  a bearer secret.
- Reading the log: Admin activity and an organization's Activity tab open on
  "Changes" (`GET /admin/audit-logs?kind=changes`): rows of non-GET requests
  (writes, sign-ins, elevations), rows without a request (host commands) and
  every refused or failed row; successful page views and the
  `admin.write_started` rows are under "All events". It is a view of the same
  chain: nothing is dropped, and the chain status, export and verification
  cover every row.
- One identity (RFC-134): the account an administrator signs in with may also
  sign in on the main site and be an ordinary member of organizations, where
  it acts with its tenant role only. The main site never reads the platform
  role (`/users/me` does not report it). The console keeps its own sign-in,
  second factor and opaque session: the tenant JWT never authenticates a
  console route and the console token never authenticates a tenant route. A
  break-glass administrator stays console-only (database rule
  `break_glass_console_only`, migration 20261029050639).
- Roster notices: every change to the administrators (added, role or state
  changed, removed, sign-in reset, identity-provider binding removed), the
  administrators' identity provider or the security-key policy is emailed to
  every other active administrator and logged with
  `alert=admin_roster_change`.
- Four-eyes approvals (see the section below): the actions that hand over or
  loosen control of the platform need a second super admin.
- Names: the console's site answers its own name and, on a port of its own,
  `localhost` (an SSH tunnel). Both come from the installation's settings
  (`gateway/entrypoint.sh`), never from a request; every other `Host` gets 421
  and never reaches the console (`gateway/admin/*.names`, `modes/http.admin`).
  TLS mode `http` in port mode with neither `OPENCTEM_HOSTNAME` nor
  `OPENCTEM_ADMIN_PUBLIC_URL` set has no name to check: it answers every name
  and the entrypoint warns. The console's cookies carry no `Domain` and the
  main site is not on `localhost`: port 443 answers that name with 421, unless
  the platform itself is installed as `localhost`. No HSTS on `localhost`: a
  browser would apply it to every port. WebAuthn stays bound to `ADMIN_PUBLIC_URL`.
- Known limit of `localhost`: a browser keeps cookies per host name, not per
  port. After a sign-in through the tunnel, every other service the
  administrator opens on `localhost` receives the console's session cookie when
  its request path is under `/api/v1/admin`, and a page of such a service can
  cause that request. The cookie is a bearer secret: the session is not bound
  to a browser, a device or an address, and whoever holds it can read the
  session's CSRF token from the API. What limits it: `HttpOnly` (a page script
  cannot read it, the service can) and that path; the session ends after 15
  minutes without use and after 8 hours at most, and on sign-out; it reads only
  until the administrator elevates (unless `ADMIN_ELEVATION=off`); a protected
  action asks for a code or a security key, but a confirmation covers the
  session's other protected actions for 5 minutes, except those that need a
  fresh one; and the holder must reach the console from an allowed network. So
  the tunnel is for the first set-up, in a private window; daily work uses the
  console's own name.
- Network: private client networks by default at the gateway and the API.
  The Compose console port binds to loopback by default (`OPENCTEM_ADMIN_BIND`
  to publish it on one private or VPN address). A peer on the deployment's own
  networks counts only as a trusted proxy: the gateway refuses direct peers on
  its own Docker networks (`OPENCTEM_ADMIN_RELAY_DENY`, except the host itself
  with a loopback publish) and requests forwarded by an untrusted proxy; the API
  refuses console requests from peers in `ADMIN_DENY_PEER_CIDRS` that are not
  trusted proxies.

## What the organization sees

A change an administrator makes to one organization's settings is also in that
organization's own audit log, as `platform.setting_changed`: what changed, the
values before and after, when, and the reason given. It says "Platform
administrator" and never who; the name, address and browser stay in the
administrators' log. This covers limits, modules, the AI use of a month, shared
sensors and scan approval (`internal/app/platformchange`). The idle policy and a
suspension have entries of their own and name nobody either; a suspension also
leaves out the reason. Changes of sign-in, the first owner and the audit chain,
console pages opened without a support grant and support sessions keep their own
entries too.

Those entries are stored with the person, also the ones from earlier versions.
The person is taken out whenever the organization reads them: list, detail,
history of a resource, activity, export (CSV and JSON lines), API, sensor
timeline, security overview, e-mails and notifications. The actor is
`platform-admin`; there is no id, address, browser or second-step detail, and the
person's e-mail address is taken out of the text and the values. Searching for
that address, or filtering by the person's id, finds nothing. The stored rows and
the hash chain do not change. Entries of support access keep the
administrator's name, and only the name, because an owner chose that person.

- The entry is written first. When it cannot be written, nothing changes and the
  answer is 503.
- When the change then fails to save, a second entry says so.
- A reason written before this log was kept is never copied to it, and the
  console no longer fills it in.

Spec: [platform-changes-in-organization-log.md](../specs/platform-changes-in-organization-log.md).

## Four-eyes approvals

Shipped (design: [RFC-022 revision 24](../rfcs/RFC-022-platform-admin-console.md#revision-24-four-eyes-approvals)).

| Protected action | When it needs a second super admin |
|---|---|
| Make a super admin | a new super admin, a promotion or reactivation to an active super admin, or the break-glass marker removed |
| Remove a super admin | an active super admin demoted, deactivated, marked break-glass or removed |
| Stop requiring security keys | the security-key policy goes from on to off |
| Remove or relax the administrators' identity provider | removed, switched off, or no longer required |
| Change the administrators' identity provider or the second factor it is trusted for | a new issuer or client id on an existing provider, or any trusted ACR/AMR value not trusted before (also on a first configuration); the target is the new issuer, client and trusted values |
| Change where platform AI sends data | platform AI is saved turned on with a provider, server address, private-network switch or API key that differs from the last one applied while on (so a first enable, a key swap and enabling a destination changed while off all ask); the target is the provider, server address, private switch and a keyed fingerprint of the key, never the key. Model and allowed-model changes and turning it off never ask; removing the key of a platform that stays on does, because the server is then called without the credential; a backend that cannot fingerprint the key refuses the save |
| Change the mail server platform e-mail is sent through | platform e-mail is saved turned on with a host, port, connection security or SMTP username that differs from the last one applied while on (so a first relay, a new host or port, a TLS downgrade and a different login ask); the target is host, port, security and username, never the password. Password rotation on the same login, sender changes, the test send and turning e-mail off never ask |
| Let an organization scan a government or military name | on a hosted service (`MANAGED_SERVICE`) only: a scope name exception is granted or extended; the target is the organization, the name, whether names under it are included and the expiry day (RFC-154) |
| Open private network ranges | only while the optional second approval is on (off by default): the private network destinations are saved with a range that opens at least one address that is closed now; ranges inside the open ones, one or several together, open nothing and never ask. The target is the ranges the change opens, and the approver sees which part of each is open already. Closing or narrowing a range and editing a note never ask |
| Give an administrator a platform role | only while the optional second approval is on (`platform_role.assign`; the target is the administrator and the role). A role that allows strictly less than the administrator's roles allow now, and taking a role away, never ask |
| Choose the organization "This platform" serves for Tenable.sc | only while the optional second approval is on (`tenable_connector.designate`), and only when an organization gains the connector; naming nobody never asks |
| Turn off the optional second approval | always when it is on or cannot be read (`second_approval.off`, target `off`) |
| Turn off the government and military name block | on a hosted service only: the blocked target names policy is saved with the rule off while it was on; target `off` |
| Reset another administrator's console second factor | always (their next sign-in enrolls a new factor) |
| Open sign-up | the stored sign-up policy opens wider than before |
| Re-sign an organization's audit chain | always |
| Restore an owner within 7 days of blocking one | an owner recovery of an organization when the platform blocked one of its owners, who had used the account, in the last 7 days (`organization.recover_owner`; the target is the organization, the new owner's address and the time of the block). Only somebody who was a platform owner before the block can approve, and it is the one action that never runs alone: when nobody can approve, it is refused until the 7 days have passed |
| Reset a user's two-factor authentication | always (`user.reset_mfa`, target `user:<id>`; a person who lost their device and codes) |

How it works for the administrators:

1. Super admin A tries the action. The console answers that another super
   admin must approve and opens a dialog: A gives a reason and asks
   (step-up). The form that started the action closes without an error, and
   the reason typed there is carried over. After asking, the dialog says the
   request was sent, names the owners who can approve, and mentions e-mail
   only where a mail server is set up. The other administrators are e-mailed.
   What waits for an owner is an item in the Overview's "Needs attention" and a
   number next to Approvals in the menu. The first comes from
   `requests.approvals_waiting` of `GET /api/v1/admin/overview`, the second from
   `approvals_waiting` of the session check (`GET /api/v1/admin/auth/validate`),
   which the console reads on every load anyway, so the menu sends no request of
   its own. The number is read again when the window gets the focus and after a
   decision. Both leave out the caller's own requests and count nothing for
   everybody who can never approve.
   An owner in a read-only session sees the number and elevates to read and
   decide the request.
2. Super admin B opens Security > Approvals and approves with a fresh code or
   security-key confirmation (or rejects). B can never be A, and a
   break-glass account never approves.
3. A repeats the action within 24 hours of asking. The approval is bound to
   A, the action and its exact target (the e-mail address, administrator or
   organization), and works once.
   An approval counts only while both A and B are active platform owners at
   the moment it is spent (not deactivated, demoted or an emergency access
   account). If one of them is not, the answer is "approval required" again and
   the approval is not spent; it works again if that person is restored within
   the 24 hours. This applies to every protected change.

The `bootstrap-admin` commands on the server need shell access, are not held
for a second approval, and are recorded in the audit log and announced to the
other administrators (by e-mail, when platform e-mail is set up).

**Optional second approval of private networks and platform roles.** Opening a
private network range and giving a platform role need a second owner only
while an installation setting is on (Security > Approvals, "Also ask for
private networks and platform roles"; `GET` and `PUT
/api/v1/admin/settings/second-approval`, a platform owner with a fresh code and
a reason). It is off after an install and after an upgrade, and the approvals
above are not affected. Turning it on is refused (409) while no other platform
owner can approve; turning it off is itself a protected act, and with one
owner left the single-owner rule above applies. A setting that cannot be read
counts as on. Whatever the setting, the other administrators are told the
ranges added or removed, or the person and role, and the reason.

The roster actions (role or active-state change, new administrator, reset of
the console second factor, break-glass test, identity-provider unbind) take an
optional `reason` (1 to 1000 characters after trimming; longer is refused with
400). It is kept in the action's admin audit row and in the gate's
`approval.used` or `approval.single_admin` row, next to the reason of the
approval request. The redesigned console sends it with every one of these
actions; it becomes required once that console ships.

With only one named super admin (break-glass accounts do not count), the
actions run on the super admin's own step-up, each recorded as critical
(`approval.single_admin`) and e-mailed to every administrator; the
Approvals page explains how to add a second super admin. Once two exist,
removing either needs the other's approval. If the other super admin is
unavailable, end their console sessions from the console and change the
roster with `bootstrap-admin` on the server. Resetting an administrator's
console second factor needs another super admin too: an administrator who lost
their authenticator signs in with a recovery code, or the operator replaces
the administrator with `bootstrap-admin -force` on the server (below). Recovery codes
(Security > Keys, "Generate recovery codes") work on every console, also one
without security keys (`ADMIN_PUBLIC_URL` and `APP_URL` empty); the second
sign-in step offers "recovery code" once the administrator holds unused ones.
New codes are shown once: the console keeps them on screen until you confirm you
saved them, also when they were the last thing needed to open it.
A new authenticator entry is labeled with the console host (for example
"OpenCTEM Admin (admin.example.com)", from `ADMIN_PUBLIC_URL`) so entries of two
installations differ; existing entries keep their label and secret.
That command is not a silent side door: every administrator it creates,
replaces (`-force`, `-force-backup`) or links (`-link`) is written in the same
transaction as a high-severity entry in the administrators' audit log
(`admin.created`, `admin.replaced`, `admin.relinked`; actor `bootstrap-admin`,
with the OS user and host), and every other active administrator gets the
roster-change e-mail. `-force` replaces only the named administrator, never
deletes an account, and says before it asks what it replaces and what it keeps:

- **An administrator with an account only for the console:** the account stays,
  with a new temporary password; its second factors, linked identities,
  sessions and any waiting reset link end.
- **An administrator who signs in with their own account** (it belongs or
  belonged to an organization, or was promoted): only the administrator entry
  and its console second factor are replaced. The account, its password, its
  two-step sign-in, sessions, memberships and records stay, and no password is
  shown, because it would also open that person's organizations. A lost
  password is reset with "Forgot password".

It keeps the role unless `-role` is given, refuses to bring back an inactive one
without `-role`, refuses to leave no active super admin, and asks for the
email to be typed back (or `-yes`).

IdP binding: the first platform IdP sign-in of an unbound administrator (matched
by verified e-mail) binds the identity only after that administrator proves
their own console second factor on the pending session; a trusted ACR/AMR
value skips the console factor only for an identity bound that way. An
unbound administrator with no console factor yet (never signed in, or reset)
is refused on the IdP while the password path is open: they enroll on the
password path first. Only while "require IdP" closes the password path is the
IdP their sole first factor and the console factor enrolled after it. Whoever
can mint an IdP token carrying another administrator's e-mail therefore cannot
sign in as them and approve their own requests.

While "require IdP" is on, a password sign-in of an administrator who must use
the IdP is answered exactly like a wrong password (401 "Wrong email or
password"), so the response never tells a guesser that a password was right.
The refusal is audited (`console.login_failed`, reason "identity provider
sign-in required") and counts toward the account's lockout; the sign-in page
learns that an identity provider exists from the public provider endpoint and
shows its button after any refused password sign-in.

API: `GET /api/v1/admin/approvals`, `POST /api/v1/admin/approvals`
(step-up), `POST /api/v1/admin/approvals/{id}/approve` (fresh step-up),
`/reject` (step-up), `/cancel` (requester); all super admin only. A protected
route refuses with `428 SECOND_APPROVAL_REQUIRED` and `details` naming the
action, the target and the caller's open request. Table `admin_approvals`
(migration `002914`), owned by the console's database role.

## Platform roles

Console authorization is by platform permission (RFC-134): the catalog and
built-in roles live in `pkg/domain/platformauthz`, every console route names
its permission in `adminRoutePermissions`, and the generated reference is
[platform-permissions.md](platform-permissions.md) (`make -C server
platform-authz-docs`). Security > Roles lists the roles, what each allows and
who holds them; an owner gives or takes the additional roles (operator,
support, security auditor, billing) there with a fresh step-up and a reason
(`POST /api/v1/admin/users/{id}/platform-roles`,
`DELETE /api/v1/admin/users/{id}/platform-roles/{role}`), never to themselves
and never a role with permissions they do not hold. New administrator can give
one additional role in the same request (`platform_role`): both are stored or
neither is, and both are audited. While second approvals are on, a role that
needs one cannot be given this way (`409 ROLE_NEEDS_APPROVAL`): create the
administrator without it, then give it on Roles. The base role (owner,
admin, read-only) follows the administrator's role on the Administrators page,
where making an owner needs a second owner. The page warns while fewer than two
named owners exist. Navigation and actions hide by permission
(`adminHas`, `adminMayHave`); the elevation dialog offers the roles held.

## Tests

- `web/console/e2e` (Playwright, `web/playwright.console.config.ts`, workflow
  `console-e2e.yml`): every console page at 1440 and 390 px (page files and the
  navigation config give the routes), axe WCAG 2.2 AA, page anatomy shared with
  the tenant app's suite, and the elevation flow with a real authenticator code.
  See `web/console/e2e/README.md`.
- `web/console/src/__tests__/app-split.test.ts`: route lists of both apps, no
  cross-imports.
- `web/console/src/__tests__/console-csrf-cookie.test.ts`: the console sets
  `console_csrf` and never `csrf_token`.
- `server/tests/unit/auth_platform_admin_single_identity_test.go`: an
  administrator's account signs in on the main site with no platform role in
  the answer; the console password check still works.
- `server/internal/infra/http/routes/platform_admin_single_identity_db_test.go`:
  the account is an ordinary member (403 on a member-administration route as
  a `member`), the console refuses the app token, the tenant API refuses the
  console token, and the console needs its second factor.
- `server/internal/infra/http/middleware/admin_audit_test.go`: the write-ahead row
  is written first, and a failing audit write refuses the request.
- `web/console/src/__tests__/console-origin.test.ts`: a write from the tenant
  origin (same host, other port), another port or a sibling host is refused
  before any API call.
- `server/internal/infra/http/middleware/admin_auth_test.go`: the CSRF token is
  bound to the session (a planted cookie is refused).
- `server/internal/infra/http/admin_listener_test.go`: listener and plane splits.
- `server/deploy/gateway/smoke-test.sh`: both sites, the allow-list, the console
  port checks.
