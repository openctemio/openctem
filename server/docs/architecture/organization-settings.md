# Organization settings: storage, concurrency and failure handling

Organization (tenant) settings live in one JSONB column, `tenants.settings`.
Each top-level key is a **section**: `general`, `security`, `branding`,
`branch`, `ai`, `risk_scoring`, `pentest`, `asset_identity`,
`asset_lifecycle`, `retest`. The key `subscribed_bundles` is written by the
module bundle store. There is no per-organization data-scope policy: a
member with no scope row sees nothing (the old
`tenants.members_without_group_see` column was dropped by migration 001483).

Code: `pkg/domain/tenant/settings.go` (typed sections),
`pkg/domain/tenant/settings_section.go` (section keys, ETags, per-section
decode), `internal/app/tenant/settings_write.go` (the write path),
`internal/infra/postgres/tenant_repository.go` (`UpdateSettingsSection`,
`UpdateProfile`).

## Who reads what

- `GET /tenants` and `GET /tenants/{t}` return the organization **profile
  only** (id, name, slug, description, logo, plan). They no longer carry the
  settings blob, which any member could read.
- `GET /tenants/{t}/settings` returns `general`, `branding` and `pentest` to
  every member; `security` (IP allowlist, allowed domains, MFA, email
  verification) and `risk_scoring` only to owners and admins. The fields are
  absent for other roles (decision B20).
- The legacy `api` section (API key switch, outbound webhook URL and a
  plaintext `webhook_secret`) was never read by anything. `PATCH
  /settings/api` is removed and migration 001052 deletes the stored key.

## Entry requirements on every organization route

An organization's access requirements (SSO enforcement, the identity provider
binding below, required two-factor, personal-account policy, outside-member
privilege rule) gate **entry to that
organization**. Token issuance evaluates them for the organization the token is
minted for. The `/api/v1/tenants/{tenant}/...` routes take the organization
from the URL and accept a token minted for another organization the caller
belongs to, so they carry one more check: `EntryGate`
(`middleware/entry_gate.go`, `AuthService.CheckEntry`). On every request it

- refuses a token bound to no organization (`403 ACCOUNT_TOKEN_NOT_ALLOWED`):
  the tenantless token that social and SSO sign-in return proves a sign-in, not
  entry to any organization; exchange it for an organization token first;
- re-applies the URL organization's requirements to the token's own session
  (`EMAIL_NOT_VERIFIED`, `OWN_SIGN_IN_REQUIRED`, `MFA_ENROLLMENT_REQUIRED`,
  `PERSONAL_ACCOUNTS_BLOCKED`, SSO required, with the second factor an SSO
  exception needs), exactly as at token issuance.

A pass is cached for 15 seconds per (session, organization), so a tightened
requirement applies within that window; a refusal or a failure to decide is
never cached and fails closed. A requirement of organization A never affects
the person's access to organization B (research/310).

### Who entered, in the organization's audit log

A sign-in itself belongs to no organization, so the organization's audit log has
its own two events (`internal/app/auth/organization_entry.go`,
[spec](../specs/organization-log-shows-who-enters.md)):

| Event | When | Once for each |
|---|---|---|
| `organization.entered` | a session gets its first token for the organization, or its first request with the organization in the address passes `EntryGate` | session and organization |
| `organization.entry_refused` (medium) | an entry requirement of the organization refuses a **member** | session, organization and reason |

Each has the person, the session, the address and browser of the request, and
`method`: how the person signed in. A sign-in through a provider that is not the
organization's own reads `other`, and never whose it is. The refusal has the
error code as its `reason`.

What somebody who is not a member tries is not in the log, and neither is a
refusal because the platform suspended the organization. API keys and connected
applications are no sessions and write neither event. The table
`session_organization_marks` keeps the events to one; its rows go with the
session. Writing them never changes the answer of a sign-in: a failed write is
logged and tried again at the next request.

### Identity provider binding

An organization trusts its own identity provider: a sign-in through it skips
the account's own password and second factor there. That trust ends at the
organization. A session issued by organization A's IdP opens organization B
only when B trusts A as the member's home organization (external members,
RFC-058), or when the account has no sign-in of its own (no password, no second
factor, not a social account: the IdP created it and is its only way in).
Otherwise token issuance and `EntryGate` answer `403 OWN_SIGN_IN_REQUIRED`, and
the person signs in with their own account (password and, when enrolled, the
second factor) or through B's own IdP. Without this, A's IdP administrator
controlled the person's access to every other organization that does not
require 2FA or SSO.

For the same reason a second factor proven by A's IdP satisfies only A's
rules, or a host's that trusts A as the member's home: it never counts for
B's personal-account policy, outside-member rule, SSO exception or owner
break-glass (the last two need the account's own password and factor).

Actions on the account itself reach every organization, so no organization's
IdP may take them in the account's name: deleting the account
(`DELETE /api/v1/me/account`) and signing out everywhere
(`DELETE /api/v1/users/me/sessions`) answer `403 OWN_SIGN_IN_REQUIRED` to an
organization IdP's session when the account has its own sign-in
(`middleware.RequireOwnSignIn`). A fresh re-authentication at the IdP does not
change that: it proves the IdP's sign-in, not the account's.

## Organization slug

The slug keys the SAML/SSO sign-in and ACS URLs. Renaming it is owner-only
(403 for admins; a profile save with the unchanged slug still works for
admins) and refused while the organization has a usable SSO identity provider
(400): the URLs registered at the IdP would stop working, and with SSO
enforced everyone but the owner would be locked out (decision B13). A
rename is audited at High.

## Writes: one section at a time, compare-and-swap

Every settings writer goes through `TenantService.writeSettingsSection`:

1. Read the tenant and the section's stored value.
2. Apply the change to that section only.
3. Persist it with a compare-and-swap on that key alone:

```sql
UPDATE tenants
   SET settings = jsonb_set(COALESCE(settings,'{}'), ARRAY[$section], $next, true),
       updated_at = NOW()
 WHERE id = $tenant
   AND (COALESCE(settings,'{}') -> $section) IS NOT DISTINCT FROM $expected
```

Consequences:

- Saving one section never rewrites another. Before this, every writer
  rewrote the whole blob from a snapshot read earlier, so a general-settings
  save, the asset-lifecycle dry-run stamp or a branding save could silently
  revert a concurrent change to the IP allowlist, the MFA requirement, SSO
  enforcement or the bundle subscription.
- A writer whose snapshot of the same section is stale loses the CAS. Without
  `If-Match` the service re-reads and re-applies the partial change (at most 3
  attempts), so fields the caller did not send keep the concurrent value.
- The organization profile (name, slug, description, logo URL) is written by
  `UpdateProfile`, which never touches `settings`.
- A name saved for a new organization or a rename may not hold characters nobody
  sees: direction controls, zero-width characters, line breaks, soft hyphens,
  fillers, variation selectors. Joiners are allowed between letters of a script
  that needs them and between emoji, variation selectors directly behind an emoji.
  Existing names stay and never stop another change (`checkName` in `pkg/domain/tenant`).

## Optimistic concurrency for clients: ETag / If-Match

- `GET /tenants/{t}/settings` and every section `PATCH` that returns the full
  settings object carry `etags`: the entity tag of each section **as stored**
  (a hash of its canonical JSON).
- Section `GET`/`PATCH` endpoints (`pentest`, `risk-scoring`,
  `asset-lifecycle`, `asset-identity`, `/organization/settings/retest`,
  `/organization/settings/closure`, and the
  section `PATCH`es) also set the `ETag` response header for their section.
- A section write may send `If-Match: <etag>`. When the section changed since,
  the API answers **409 `SETTINGS_CONFLICT`** with
  `details: {section, etag, current}`; `current` is the stored section with
  secrets redacted (`RedactSettings`). Without `If-Match` the write behaves as
  described above.
- The web console sends the section tag from its cached `GET /settings` on the
  general, security, branding and API saves (`useSettingsSectionMutation`), and
  on a conflict reloads the settings and shows the server message.

## Failure handling: a corrupt section fails closed

- Sections are decoded one by one (`SettingsFromMapChecked`). A section that
  cannot be decoded falls back to its own default; the others are unaffected.
  (Before, one wrongly typed key reset every section, including security, to
  defaults: empty IP allowlist, MFA off.)
- Enforcement points read security with `Tenant.SecuritySettingsStrict()`, which
  returns an error for an unreadable security section:
  - the IP allowlist gate denies the request;
  - the SSO enforcement gate and the token-mint SSO check refuse;
  - the token-mint 2FA check refuses, and "does any of my organizations require
    2FA" counts the organization as requiring it.
- A write to an unreadable section is refused (500, logged as an error), so it
  is never overwritten with defaults. Writes to other sections still work.
  An operator fixes the stored JSON.

## IP allowlist cache and cross-replica invalidation

Every API replica caches each organization's IP allowlist for 30 seconds in
the IP allowlist gate. After a change to the `security` section (the owner's
PATCH), the replica that served it drops its entry at once and publishes the
tenant id on the Redis channel `ip_allowlist:changed`; every other replica
drops its entry on receipt, so a removed address is refused everywhere at
once. It is the same bus as module toggles (`CacheInvalidationBus`,
`modules:changed`).

- The message carries only the origin replica and the tenant id (no tenant
  data), is size-capped and the id must be a UUID. Redis is a hint: a message
  can only drop a cache entry, and the next request re-reads the database, so
  a forged message cannot grant access.
- The 30 second TTL stays as the bound when a message is lost, Redis is down
  or the subscription has not started; without Redis the behaviour is local
  invalidation plus the TTL.

## Audit: every change carries a diff

Configuration changes are written to the tenant audit log with a field-level
before/after diff (`internal/app/audit/settings_diff.go`, `DiffChanges` /
`NewChangeEvent`):

- the diff holds only the fields that changed, as dotted paths
  (`ip_whitelist`, `webhook.url`); `metadata.changed_fields` lists them;
- a field whose name marks a secret (`*secret*`, `*password*`, `api_key`,
  `access_key`, `*token*`, `credentials`, ...) is recorded as `"[changed]"`,
  never as its value;
- strings are cut at 256 characters and lists at 50 items.

Severity follows what the change does, not which endpoint it came through:

| Change | Severity |
|---|---|
| security: 2FA requirement off, SSO enforcement off, IP allowlist emptied | Critical |
| security: IP allowlist widened (an entry outside every previous range), allowed domains widened or removed, email verification `never`, private-target local policy off | High |
| security: any other change (tightening, neutral) | Medium |
| organization slug renamed (SAML/SSO URLs depend on it) | High |
| organization name, description, logo | Low |
| SCIM token created | High |
| SCIM token revoked | Medium |
| evidence storage configuration (`storage_config.updated`, keys redacted) | High |
| invitation canceled or declined (`invitation.deleted`), resent (`invitation.resent`) | Low |
| integration created / enabled / disabled / plain update | Medium |
| integration update that changes credentials (`integration.credentials_changed`) or a URL | High |
| integration deleted | High |
| Jira/GitHub inbound webhook secret read (the response carries it) or rotated | High |
| pending notification deleted from the outbox / retried | Medium / Low |
| SLA policy created or updated | Medium; High when any window got longer |
| SLA policy deleted | High |
| priority rule created / updated / deleted (re-classifies findings) | High |
| scope rule created / updated / deleted (changes what members see) | High |
| assignment rule created / updated / deleted | Medium |
| template source created / updated / enabled / disabled / deleted | Medium |

Integration diffs are taken from the redacted API view, without fields that
change on their own (status, sync times, counters); header maps and the
password in a URL's user info are never recorded.

Every other section save (general, branding, branch, pentest, risk scoring,
asset lifecycle/identity, retest) keeps its action and severity and
now carries the diff too.

## Tests

- `internal/app/tenant/settings_cas_db_test.go` (Postgres): racing saves of two
  sections both persist; a stale `If-Match` is refused and the stored value is
  unchanged; bundles, the dry-run stamp and a profile save do not disturb other
  keys; a corrupt security section is never rewritten and reads fail closed.
- `pkg/domain/tenant/settings_section_test.go`: per-section decode, ETag
  stability, `If-Match` parsing.
- `internal/infra/http/handler/settings_conflict_test.go`: the 409 body redacts
  secrets.
- `web/src/features/organization/api/__tests__/use-tenant-settings-if-match.test.tsx`.
- `internal/app/audit/settings_diff_test.go`, `internal/app/tenant/settings_audit_test.go`:
  diff, redaction, truncation, severity rules.
- `internal/app/tenant/settings_audit_db_test.go`, `internal/infra/http/handler/scim_token_audit_db_test.go`,
  `internal/infra/http/handler/storage_config_audit_db_test.go` (Postgres): one
  audit row per change with actor, diff and severity; no secret in the row.
- `internal/infra/http/handler/config_audit_db_test.go` (Postgres): priority
  rule create/update/delete rows (High, actor, diff); SLA and integration
  severity/view rules.

## Hidden until wired

A settings control is shown only when something reads its value (owner
decisions B5, B6). These are hidden in the web console, and
`web/src/config/__tests__/inert-settings-controls.test.ts` keeps them hidden:

- organization session timeout (until per-organization session policy is
  enforced; the stored value is no longer sent on save);
- organization industry and default language;
- the second language picker on Preferences (the user menu picks the language);
- the personal time zone, date format and time format on Preferences (saved
  in the browser only; no date formatter read them). They come back when one
  shared date formatter honours them;
- the e-mail digest and desktop notifications (no sender yet).

**Organization time zone** (`general.timezone`, Settings > General): the
organization's clock. Emerging-threat quiet hours and the digest hour
(`app/threatalert/planner.go`) and scan approval hours (`app/scangov`) use it;
any IANA zone is accepted (the zone database is embedded in the binary).
Dates on screen use the viewer's browser zone.

**Precedence.** A value comes from the most specific layer that sets it:
platform default (env or console), then organization, then user. A platform
ceiling (env or console) bounds what an organization may choose, and an
organization security floor (MFA, SSO, IP allowlist) cannot be loosened by a
user. The time zone is split by purpose: the organization's for schedules,
the viewer's for display.

The `/settings/integrations/saml` and `/verified-domains` explainer pages
redirect (308) to Sign-in, whose Single sign-on section lists the organization's
connections and, when it has none, says to contact the platform administrator. Modules "Remove my changes" says what the
server does: it deletes your per-module overrides, so modules follow your
bundles again (a module outside them turns off).
