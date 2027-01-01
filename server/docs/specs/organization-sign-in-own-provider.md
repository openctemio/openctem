# An organization sets up its own Microsoft or Google Workspace sign-in

- Status: Building. The settings read, removal and disconnect come first; preparing, testing and turning on follow.
- Design: RFC-161, sections 8, 8.2 and 8.3.
- Paths are under `server/` unless they start with `web/`.

## 1. Scope

In: own Microsoft app, Google Workspace, prepare, test, review, turn on, replace, disconnect, the console question.
Out: Okta, SAML, the shared Microsoft button, adding domains, changing required single sign-on, a password for an owner who has none, "Ask" buttons.

Words: **admin** is an organization administrator, **owner** an organization owner, **platform** the platform administrator. A **draft** is a prepared setup. A **connection** is a row of `tenant_identity_providers` or `saml_providers`.

## 2. States

The state is worked out from data, never stored as a word.

| State | Is true when | Can anybody sign in with it |
|---|---|---|
| draft | a draft row without a passed test of its current revision | no |
| tested | the draft's passed test belongs to its current revision and is at most 7 days old | no |
| waiting | tested, and the last test was made by an admin | no |
| on | connection row, active, organization not locked | yes |
| replaced | not a resting state: turning on a draft for a provider that is already connected updates the same connection row | yes, with the new values |
| turned off | connection row, not active | no |
| locked | row in `tenant_sso_locks` | no; nothing can be turned on |

| From | To | Who | Rule |
|---|---|---|---|
| none | draft | admin, owner | one draft per organization and provider |
| draft, tested, waiting | draft (revision + 1) | admin, owner | every saved edit voids the test, also one that changes nothing |
| draft | tested or waiting | admin, owner | the test read exactly this revision |
| tested, waiting | draft (revision + 1) | owner: Send back. Platform: turning any connection of the organization off, or locking | |
| tested, waiting | on, or replaced | **owner only**, with a typed code | section 6; the draft row is deleted in the same transaction |
| draft, tested, waiting | none | admin, owner: discard. Daily sweep: unchanged for 30 days | |
| on, turned off | none (removed) | owner, with code or password | section 7 |
| on | turned off, locked | platform | sessions end |
| turned off | on | owner, only through a new draft with the secret typed again and a new test | there is no plain "turn on again" |

## 3. Who may do what

| Act | Member | Admin | Owner | Platform |
|---|---|---|---|---|
| Read the page and drafts (never the secret) | no | yes | yes | console, as today |
| Prepare, edit, test, discard | no | yes | yes | proposes through today's approval |
| Review, send back, turn on | no | no | yes | no |
| Disconnect | no | no | yes | emergency off |
| Allow owner setup on the installation | no | no | no | platform owner |

Every write also needs, in this order: a browser session (API keys, service accounts and MCP get 403), the organization taken from the session, the role, the switch (`RequireOwnerSetup`, read fresh) and no lock. Two exceptions: **discard** works with the switch off, and **discard** and **disconnect** work while locked.

Proof:

- Prepare, edit, test, discard, send back: today's `requireStepUp()`. A draft opens nothing, and an admin who signs in only through the company must not be stuck.
- Turn on: the authenticator code, in the request body, checked by `VerifyStepUp` with the TOTP field only. An open step-up window, a password, a recovery code or a fresh provider sign-in never counts, and no organization policy relaxes it. An owner without a code sets one up in the same dialog, and the first code of the new authenticator is the typed code (section 12b).
- Disconnect: the code; the password only when the account has no code. In the body. A fresh provider sign-in never counts.
- Failures count towards the lockout and are audited as today (`auth.step_up_failed`).
- All cheap refusals run **before** the code is read, so a refusal does not burn a code. The transaction checks them again.

## 4. API

Base: `/api/v1/organization/settings/sso`, group built with `buildTokenTenantMiddlewares`, like `routes/ai_access.go:46`. The RFC says `/api/v1/settings/sso`; `docs/architecture/api-conventions.md` puts settings of the caller's organization under `/api/v1/organization/`, so that wins. No organization id in any path.

| Method and path | Who | Body | Answer |
|---|---|---|---|
| `GET /` | admin, owner | | 200, below |
| `POST /drafts` | admin, owner | `provider`, `client_id`, `client_secret`, `directory_id` (Microsoft), `client_secret_expires_on` (Microsoft, optional) | 201 draft |
| `PUT /drafts/{draft_id}` | admin, owner | the same without `provider`, plus `revision`; `client_secret` may be left out when `client_id` and `directory_id` are unchanged | 200 draft |
| `DELETE /drafts/{draft_id}?revision=` | admin, owner | | 204 |
| `POST /drafts/{draft_id}/tests` | admin, owner | `revision` | 201 `test_id`, `url`, `token`, `expires_at` (as the console test) |
| `GET /drafts/{draft_id}/tests/{test_id}` | the person who started it | | 200 `SSOTestResult` |
| `GET /drafts/{draft_id}/review` | owner | | 200, below |
| `POST /drafts/{draft_id}/send-back` | owner | `revision` | 200 draft |
| `POST /drafts/{draft_id}/turn-on` | owner | `revision`, `seen`, `totp`, `set_up` (optional) | 200 connection; with `set_up` see section 12b |
| `GET /connections/{id}/removal` | owner | | 200 `provider`, `can_sign_in`, `members`, `may_lose_access`, `ends_own_session` |
| `POST /connections/{id}/disconnect` | owner | `totp` or `password` | 200 `signed_out`, `own_session_ended` |

`GET /` answers:

```json
{
  "setup": {"allowed": true, "reason": null, "locked": null},
  "sso_required": false,
  "connections": [{"id": "", "provider": "entra_id", "name": "Microsoft", "directory_id": "", "client_id": "",
                   "domains": [], "on": true, "set_by": "organization", "can_sign_in": 31, "members": 42,
                   "client_secret_expires_on": null}],
  "drafts": [{"id": "", "provider": "entra_id", "client_id": "", "directory_id": "", "client_secret_expires_on": null,
              "revision": 3, "state": "waiting", "prepared_by": "", "prepared_at": "",
              "test": {"status": "passed", "by": "", "account": "", "workspace_domain": null, "at": "", "expires_at": ""},
              "sent_back_at": null, "replaces_connection_id": null}],
  "return_addresses": {"entra_id": "", "google_workspace": ""},
  "turn_on": {"way": "code", "first": null, "sign_in_first": false, "reason": null, "another_owner_can": false}
}
```

`setup.reason` is `set_by_platform` or `locked`; `setup.locked` is `{at, reason}` and never names a person. `turn_on.way` is only sent to an owner (section 9). SAML and Okta connections are listed too; an owner may disconnect them, not change them. `set_by` is `organization` when the row's last turn-on came through this API, else `platform`.

`review` answers the draft's real values, `prepared_by` with role, the test, `replaces` (old `client_id`, or null), `kept` (null without a replaced connection, else its `domains`, `auto_provision`, `role` and `on`, which turning on leaves as they are, except that the connection is on afterwards), `members`, `sso_required`, `new_people` (`domains`, `role`; empty means nobody new) and `seen`. `seen` is the SHA-256 of all of these in a fixed order, except the member count. The server works it out again at turn-on.

Provider rules:

- Only `entra_id` and `google_workspace`. Anything else, also `okta`: 400.
- The decoder refuses unknown fields (`DisallowUnknownFields`), so `issuer`, `issuer_url`, `host`, `url`, `tenant_identifier`, `scopes`, `allowed_domains`, `role`, `auto_provision` and, for Google, `directory_id` are a 400. They are never ignored in silence.
- `directory_id` is a UUID, checked by today's `validateTenantIdentifier`. The names `common`, `organizations` and `consumers` are refused, and so is Microsoft's directory for personal accounts, `9188040d-6c67-4c5b-b112-36a304b66dad`.
- `client_id` 1 to 500 characters, for Microsoft a UUID, for Google ending in `.apps.googleusercontent.com`. `client_secret` 1 to 1000. Control characters are refused.
- Hosts are constants. The leaving page is skipped because only `login.microsoftonline.com` and `accounts.google.com` can be the target.

Refusals (new codes go into `pkg/apierror/codes.go`):

| HTTP and code | When | New |
|---|---|---|
| 400 `BAD_REQUEST` (unknown field, unreadable body), `VALIDATION_FAILED` (a value) | field rules above | |
| 403 `FORBIDDEN` | wrong role, or no browser session | |
| 403 `SET_BY_PLATFORM_ADMINISTRATOR` | the switch is off or cannot be read | yes |
| 403 `TWO_FACTOR_NEEDED` with `way` | an owner turns on without a code | yes |
| 403 `STEP_UP_FAILED`, `STEP_UP_CODE_USED`, `ACCOUNT_LOCKED`, `STEP_UP_UNAVAILABLE` | as `local_auth_stepup_handler.go:172-184` answers today; share its mapping | |
| 404 | unknown id, another organization's id, another person's test | |
| 409 `DRAFT_EXISTS` with `draft_id` | a draft for this provider exists | yes |
| 409 `DRAFT_CHANGED` | `revision` or `seen` is old | yes |
| 409 `TEST_NEEDED` | no passed test of this revision, or older than 7 days | yes |
| 409 `CLIENT_SECRET_EXPIRED` | the noted date has passed | yes |
| 409 `OTHER_DIRECTORY` | the provider is connected with another directory or workspace | yes |
| 409 `SSO_CHANGE_WAITING` | a platform proposal for this provider waits | yes |
| 409 `SSO_LOCKED`, `LAST_SSO_CONNECTION` | | exist |
| 409 `LAST_WAY_FOR_OWNERS` | disconnecting would leave no active owner with a way in | yes |
| 402 or 403 as `requireRoomForConnection` answers today | plan has no room for one more connection | |
| 429 | limits below | |

Limits: tests 10 in 10 minutes per person and 30 per organization; turn-on and disconnect 10 in 10 minutes per person. Use `UserMiddleware` and `TenantMiddleware` (`middleware/ratelimit.go:127`, `:135`).

## 5. Data

Migration `<timestamp>_organization_sign_in_drafts` (PR 2), new empty table, no change to a live table except one nullable column:

```sql
SET LOCAL lock_timeout = '2s';
CREATE TABLE tenant_sso_drafts (
    id                       uuid NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id                uuid NOT NULL,
    provider                 text NOT NULL,
    client_id                text NOT NULL,
    client_secret_encrypted  text NOT NULL,
    directory_id             text,
    client_secret_expires_on date,
    revision                 integer NOT NULL DEFAULT 1,
    prepared_by              uuid,
    prepared_at              timestamptz NOT NULL DEFAULT now(),
    tested_revision          integer,
    tested_by                uuid,
    tested_account           text,
    tested_workspace_domain  text,
    tested_at                timestamptz,
    sent_back_by             uuid,
    sent_back_at             timestamptz,
    notified_revision        integer,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_tenant_sso_drafts PRIMARY KEY (id),
    CONSTRAINT uq_tenant_sso_drafts_provider UNIQUE (tenant_id, provider),
    CONSTRAINT fk_tenant_sso_drafts_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT fk_tenant_sso_drafts_prepared_by FOREIGN KEY (prepared_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_tenant_sso_drafts_tested_by FOREIGN KEY (tested_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_tenant_sso_drafts_sent_back_by FOREIGN KEY (sent_back_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT chk_tenant_sso_drafts_provider CHECK (provider IN ('entra_id', 'google_workspace')),
    CONSTRAINT chk_tenant_sso_drafts_directory CHECK ((provider = 'entra_id') = (directory_id IS NOT NULL)),
    CONSTRAINT chk_tenant_sso_drafts_tested CHECK (tested_revision IS NULL OR (tested_revision = revision AND tested_at IS NOT NULL
        AND tested_account IS NOT NULL AND (provider = 'entra_id' OR tested_workspace_domain IS NOT NULL)))
);
CREATE INDEX idx_tenant_sso_drafts_updated ON tenant_sso_drafts (updated_at);
CREATE POLICY tenant_sso_drafts_tenant_isolation ON tenant_sso_drafts
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
ALTER TABLE tenant_identity_providers ADD COLUMN set_up_by_organization_at timestamptz;
```

Add COMMENTs in the style of `20261229113542_sign_in_lock.up.sql`. The table check means an edit that forgets to clear the test fails in the database too. Down: drop both. An older API instance ignores both.

`set_up_by_organization_at` gives `set_by`. A platform change that is approved later clears it.

The repository always filters by `tenant_id` and `id` together. The secret is encrypted as `client_secret_encrypted` is today, and is in no answer, log or audit entry.

The daily sweep (`internal/infra/controller/sso_secret_expiry.go`) deletes drafts with `updated_at` older than 30 days. A test does count as a change of `updated_at`.

## 6. Testing and turning on

**Test.** `StartProviderTest` gets a draft form: it reads the values from the stored draft at the named revision and keeps `draft_id` and `revision` in `ssoTestRecord`. Everything else (browser binding, state prefix, nonce, PKCE, one use, 404 for another person) stays. A finished test writes to the draft with `UPDATE ... WHERE tenant_id AND id AND revision = tested revision`; zero rows means the draft moved on and nothing is written. A passed test sets the test fields. A failure that speaks about the setup (`client_refused`, `exchange_failed`, `email_unverified`, `invalid_token`) clears an earlier pass of that revision. Cancelling, or another browser, clears nothing. A test opens no session, creates no account and links nobody.

**Google.** The workspace domain is never typed. The test accepts any non-empty `hd` (a flag that only the draft test can set on `resolvedProvider`; `sso.go:976` stays as it is for sign-in) and stores it as `tested_workspace_domain`. No `hd` means a personal account: the test fails with `domain_not_allowed`. A new connection gets `allowed_domains = [hd]`, also when the domain is proved. The review shows it. A company with several workspace domains asks the platform administrator until adding domains is built.

**Microsoft.** The directory id is pinned as today. The test needs `xms_edov`, as a sign-in does.

**New people.** At review the server looks for proved domains of the organization that admit new people by themselves (`jitProvisioningAllowed`, `sso.go:1034`); for Google only `hd` itself. With one or more, the review lists them with the role and the connection stores `auto_provision = true`. With none it stores false and the review says nobody new gets in. This is for a new connection, whose `default_role` is `viewer`. A replaced one keeps its own values: the review shows them under `kept`, and lists as new people every domain the kept connection admits, not only the tested workspace's. A later domain change follows its own rules.

**Turn-on transaction**, in this order:

1. `keepLastConnection(unlessLocked(...))`: locks the organization's row, checks the lock.
2. Lock the draft row; compare `revision`; check the test and its age, and the secret's date.
3. Read the actor's membership `FOR SHARE` and run the SQL of `IsActiveOwner` (`organization_status_repository.go:116`) in this transaction.
4. Refuse when a platform proposal for this provider waits (`idp_create`, or `idp_update` of this connection).
5. Work out the review again and compare `seen`. Who the connection would admit, whether a Google Workspace is the same one and whether there is room are asked right before the transaction, so the transaction waits for no second database connection. Inside it only those answers are given: if the replaced connection or the number of connections is no longer what was asked about, it refuses with `DRAFT_CHANGED`.
6. An existing connection for the provider: same directory (Microsoft) or same workspace domain (Google), else `OTHER_DIRECTORY`. For Google it is the same workspace when `googleWorkspaceDomainRefusal` would let `hd` in through the existing row. No connection: check the plan's room.
7. New: insert, with `issuer_url` null and the provider's default scopes. Existing: change only `client_id`, secret, expiry date, `is_active = true` and `set_up_by_organization_at`. Its domains, admission and role stay as they were, and the review shows them, so changing a secret never opens or closes the door for anybody.
8. Delete the draft.

After the commit: audit, `ConnectionChanged` (`added`, `changed` or `turned_on`). `RequireOwnerSetup` runs right before the transaction.

Lock order everywhere: waiting-change row, organization, draft, membership, sign-in gate. `TurnOff` and `Lock` additionally run `UPDATE tenant_sso_drafts SET revision = revision + 1, <test fields> = NULL WHERE tenant_id = $1`, after they hold the organization, so a setup tested before an emergency is never turned on after it without a new test.

**Replace** keeps sessions and links: people are bound to the directory's object id (`federated_identity.go:295`), which does not depend on the client id. A person last bound by the older `sub` form links once more.

## 7. Disconnect

One transaction: close waiting changes (`closeWaitingChanges`, `connection_removed`), then `keepLastConnection` without `unlessLocked`, owner check as above, count owners who still get in, take the sign-in gate, delete the row, `endSessionsOf`. After the commit the same cut as `signinlock.Service.cut` (sessions and sockets), audit, notices.

- Links stay, so connecting the same directory again asks nobody to link again.
- The last working connection while single sign-on is required: `LAST_SSO_CONNECTION`.
- No active owner would still get in: `LAST_WAY_FOR_OWNERS`. Only when the connection is on; removing one that is off takes nothing away.
- The actor's own session may be one of those that end. The dialog says so (`ends_own_session`), and the web goes to the sign-in page.
- An active draft for the provider stays.

## 8. Audit, mails, notices

| Event | Severity | Metadata |
|---|---|---|
| `sso.draft_saved` | medium | provider, draft id, revision, changed field names |
| `sso.draft_tested` | low | provider, draft id, revision, result, reason |
| `sso.draft_sent_back`, `sso.draft_discarded` | medium | provider, draft id, revision |
| `sso.identity_provider_created`, `_updated` (exist) | critical | provider, directory id or workspace domain, client id, `prepared_by`, `tested_by`, `tested_at`, `second_factor: totp`, `replaces` |
| `sso.identity_provider_deleted` (exists) | critical | provider, sessions ended, proof kind |

The test account's address stays in the draft and the review, not in the audit entry. The server log carries provider, organization id and result only. The sweep writes `sso.draft_discarded` with the system as actor.

| What happened | In the app | Mail | To |
|---|---|---|---|
| A test passed and the state is waiting; once per revision (`notified_revision`) | yes, `TypeSSOChangePending`, link to the Sign-in tab | yes | all active owners except the tester |
| Sent back | yes | no | the preparer, if still a member |
| Turned on, replaced, disconnected | yes, `ConnectionChanged` | yes | all active owners, the actor too |

A failed notice never undoes the change; it is logged.

## 9. An owner without a code

`turn_on.way`, and the same fields in `TWO_FACTOR_NEEDED`:

| `way` | When | Screen |
|---|---|---|
| `code` | the account has an authenticator that counts in this organization | setappr |
| `set_up`, `first: password` | no code, the account has a password | setmfa, then back to this draft |
| `set_up`, `first: sign_in` | no code, the person signed in with their own Microsoft, Google or GitHub account | the same, with today's fresh sign-in |
| `set_up`, `first: mail` | no code, and the session comes from this organization's own connection | ownrev, ownmail, ownapp, owndone |
| `platform`, with `reason` | as the row above, but the emailed code cannot be used: `no_mail`, `address`, `other_organization`, `not_confirmed` | ownlast, then ownapp, owndone |

There is no `another_owner`. `another_owner_can` is a yes or no that adds one quiet line to the review; no owner is named. `GetMFAStatus.Supported` cannot decide this: it looks at the account and says yes for a company Microsoft account that `SessionMFAChallenge` then refuses (`mfa.go:521`, `:839`). PR 2a makes it look at the session too. Everything else is in section 12b.

## Known limits

- A session opened through one organization's connection opens another organization when that one trusts the first, and also when the account has no sign-in of its own (no password, no social sign-in and no authenticator that counts there). Such an account was made through the first organization's connection and admitted by the second.
