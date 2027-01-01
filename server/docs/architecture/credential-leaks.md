# Credential leaks

Leaked credentials (an e-mail or username with the password, token or key that
leaked) are `credential_leaked` exposure events. They are imported by JSON or
CSV ([API](../api/credential-import.md)) or created by the secret-scanning
bridge ([secret scanning](secret-scanning.md)), and listed on the
**Credentials** page.

Status: shipped (Community). This page covers how the leaked secret is
protected; import, dedup and lifecycle are in the API document.

## What is stored about the secret

| Field (`exposure_events.details`) | What | Returned by reads |
|---|---|---|
| `secret_masked` | `********`, or a 4-character vendor prefix for long API keys and tokens | yes |
| `secret_fingerprint` | HMAC-SHA256 (first 128 bits, hex) under the organization's fingerprint key | yes |
| `secret_fingerprint_version` | `2`: the per-organization recipe | yes |
| `secret_value_enc`, `secret_enc_scheme` | the value, AES-256-GCM under `APP_ENCRYPTION_KEY`, **only when the organization keeps values** | never (only the audited reveal) |
| `secret_fingerprints_seen` | fingerprints of every secret reported for this leak, at most 100: tells a new password from a repeated one when the leak is closed | never |
| `extra_<name>` | extra fields of an import that are known to carry no secret (`pkg/domain/credential/extra.go`) | yes |
| `extra_sealed_fields` | names of the other extra fields | yes |
| `extra_enc`, `extra_enc_scheme` | their values, one AES-256-GCM ciphertext, **only when the organization keeps values** | never |
| `credential_type` | password, api_key, ... | yes |

The plaintext is never stored, logged or returned by a list or detail read.
`POST /api/v1/credentials/{id}/reveal` decrypts it for a holder of
`findings:credentials:reveal` and writes an audit event first.

Rows imported before extra fields were sealed may hold them in clear
(`extra_pass`). Every read masks such a field unless it is one of the known
harmless ones; the stored rows are not changed.

## Who sees leaked accounts

| Permission | Owner, Administrator | Member, Viewer | What it opens |
|---|---|---|---|
| `findings:credentials:read` | yes | no | which accounts leaked, where and when |
| `findings:credentials:write` | yes | no | import, close, reopen |
| `findings:credentials:reveal` | yes | no | one stored value at a time |

Any role an organization makes itself can hold them. No check looks at the name
of a role; owners and administrators pass every permission check.

A leaked account is also an exposure. The exposure register
(`/api/v1/exposures`, `/api/v1/attack-surface/exposures`) follows the same
permissions (`internal/app/exposure/leaked_accounts.go`):

- without `read` the kind is left out of lists, counts, searches and the
  by-asset view, and an id answers 404;
- without `write` it cannot be added, changed or deleted there (403; one item of
  a bulk ingest is refused with its reason).

The kind (`credential_leaked`) is wider than imported accounts. It also holds
keys and passwords that detection rules find on the organization's own web pages,
and secrets found in code. A person without `read` does not see those rows in
the register either: a missing row does not mean that it was fixed. Secrets
found in code are still listed as findings.

Where a text is read by people whose permissions are not known, the account is
not named: messages to channels and the audit entries of the register say
"Leaked credential" and link to it, and the attack surface change feed leaves
the kind out.

## Fields stored readable by an older version

An older import kept every extra field readable, also one that held a password.
No page or API shows them now, but the database and its backups hold them. The
upgrade counts them and changes nothing: a line in the server log at start, the
`doctor` command, and the console (Overview and **System > Leaked credentials**)
give the number of accounts and organizations, never an account.

There an administrator with `platform.settings.general.write` encrypts them:
a fresh step-up, a confirmed backup and a reason. One press works in batches of
200 for at most 10 seconds and says how many are left; pressing again goes on,
and an encrypted account is not touched twice. Only the fields change and the
row's "updated" time, not the state, first and last seen, or history of the leak. The audit entry holds numbers. Accounts
whose encrypted part belongs to another key are left as they are and counted.
Where an account holds the same field both readable and encrypted, the encrypted
value, which is the newer one, stays and the older readable one is removed.

The main leaked password is different: the server encrypts a value still stored
readable by itself at every start, because it always knew that field to be a
secret. The extra fields wait for an administrator: which of them hold a secret
is decided by a list of harmless names.

It cannot be undone, and an older version of the server does not show the
fields afterwards. Backups made before still hold the clear text: delete them
when they are no longer needed.

## Showing one value

`POST /api/v1/credentials/{id}/reveal` shows the secret, or one hidden extra
field (`{"field": "..."}`, a name from `hidden_fields`). In order: permission,
recent sign-in, tenant and data scope, limit, decryption, audit entry, answer
with `Cache-Control: no-store`. Without an audit log or a limit nothing is
shown (503). An API key cannot show a value.

One person shows at most 20 values in 10 minutes, counted in Redis over all
servers (in the process when Redis is not reachable). After that the answer is
429, one audit entry is written and the administrators get one message.

The page keeps a shown value only in the field that shows it. It hides after 30
seconds, when the window or tab is left, and when another value is opened.

## Per-organization fingerprint

The fingerprint key of organization `T` is

```
HKDF-SHA256(secret = APP_ENCRYPTION_KEY string,
            salt   = "openctem:credential-fingerprint:v2:",
            info   = "openctem:credential-fingerprint:v2:" || T)
```

(`pkg/domain/credential/secret.go`, `SecretProtector.Fingerprint`). The same
secret leaked twice in one organization has one fingerprint, so the
organization can see a reused or re-shared password. The same secret in two
organizations has two unrelated fingerprints: a database reader, an insider or
a backup cannot tell that two organizations share a leaked password. The key
material is never used directly as an HMAC key, and no fingerprint is written
without an organization.

### Re-key of stored fingerprints

Builds before this keyed every fingerprint with one install-wide key. On
every start the server, after sealing any plaintext rows, runs
`postgres.RekeyLeakedCredentialFingerprints`:

- it selects rows with a sealed value and a fingerprint not marked version 2,
  in batches of 200 ordered by id, each batch its own transaction with the rows
  locked `FOR UPDATE`;
- it decrypts the value, recomputes the organization's fingerprint and sets
  only `secret_fingerprint` and `secret_fingerprint_version` (the sealed value
  and every key are untouched), with the `UPDATE` pinned to the row's tenant;
- a row whose value cannot be decrypted (wrong key) is left as it is, counted
  as `unrecomputable` and logged;
- it is idempotent (a re-keyed row is no longer selected) and resumable (an
  interrupted run continues on the next start); replicas may run it at the
  same time.

Rehearse on a restored backup with
`go run ./cmd/encrypt-credentials -dry-run` (counts the rows to re-key). To
roll back to an older build, stop the new servers and run
`go run ./cmd/encrypt-credentials -revert-credential-fingerprints`, which puts
back the install-wide fingerprint computed from each sealed value. No schema
migration is involved.

`cmd/rekey` (rotation of `APP_ENCRYPTION_KEY`) recomputes the fingerprint
under the new key in the per-organization recipe, and re-encrypts the sealed
value and the sealed extra fields. The list of seen fingerprints is not
recomputed (only the newest value is stored): after a rotation, a source that
repeats an older undated password may reopen a closed leak once.

## Keeping the value: an organization setting

Whether the value is kept is decided per organization:

| Layer | Where | Who |
|---|---|---|
| Organization | `tenants.settings.credentials.store_secret_values` (true, false, or absent), **Settings > Leaked credentials**, `GET/PUT /api/v1/organization/settings/credentials` | owners and administrators; audited high (`tenant.credential_settings_updated`) |
| Platform default | `platform_settings` key `credentials.leaked_secret_storage`, console **System > Leaked credentials**, `GET/PUT /api/v1/admin/settings/leaked-secret-storage` | any administrator reads; a super admin with a fresh step-up and a reason changes it; audited critical, every administrator is told |
| Code default | while nothing is stored: kept on a self-managed install, not kept on a managed service (`MANAGED_SERVICE`) | – |

The organization's own choice wins; absent, the platform default applies. When
the value is not kept, an import stores only the mask, the type and the
fingerprint: nothing is revealable (`has_secret` false, reveal answers 404).
A re-import of a credential whose old value was kept removes that ciphertext
when the new value is not kept. An unreadable setting keeps nothing (fail
closed). The decision is read once per import.

The setting applies to new writes (credential import and the generic exposure
create and ingest endpoints). Values kept before the setting was turned off
stay until the credential is deleted; the start-up sealing of legacy plaintext
rows encrypts them as they are.

## Checking whether keys found in code still work

An organization setting, `check_leaked_keys` in the security settings, says
whether scans may ask a key's issuer whether a key found in source code still
works. No scan checks a key yet; this is the switch
(spec: `docs/specs/leaked-key-check.md`).

- Off by default. Only the organization's owner changes it, with
  `PATCH /api/v1/tenants/{tenant}/settings/security` and a recent second
  factor. Administrators, members, API keys and AI connections get 403.
- Every change is audited (`tenant.leaked_key_check_changed`, critical) and
  the other owners and administrators are told in the app.
- `LEAKED_KEY_CHECK_DISABLED=true` forbids it for every organization. The
  server administrator can never turn it on. Turning it on is refused while
  forbidden; a choice stored before is kept but not in effect, and turning it
  off still works. Code that acts on the setting reads
  `TenantService.KeyCheckOn`, which answers false when forbidden or when the
  organization cannot be read.
- The console does not show the switch until a scan can check a key
  (`KEY_CHECK_SHOWN` in the web, `keyCheckListed` in the security overview).
  Then it is on Settings > Leaked credentials, not behind the credentials
  module (code scans find keys either way), and the security overview shows
  the value and links there.

## Threat model

- **Cross-tenant correlation** (database reader, insider, backup): fingerprints
  are keyed per organization; the re-key removes install-wide fingerprints.
- **Offline guessing of a fingerprint**: needs `APP_ENCRYPTION_KEY`.
- **Exposure of stored values** (SaaS operator, breach of the database plus
  key): an organization or the platform default can keep no value at all.
- **A member widening storage**: only owners and administrators change the
  organization setting; only a super admin changes the platform default.
- **A feed that names its password field freely**: only fields on a fixed list
  are stored readable, all others are sealed or dropped.
- **A repeated record that reopens finished work**: only new evidence reopens
  ([rule](../api/credential-import.md#when-a-closed-leak-comes-back)).
- **Logs**: the import logs ids, counts and kinds of source, never an account,
  a secret or the content of a refused row.
- **Tenant isolation**: the organization comes from the authenticated
  principal, never the request body; every update is pinned to `tenant_id`.

## The Credentials list

The list (`/credentials`) follows the shared list pattern of the console: one
line per leak (identifier and credential type, kind and name of the source, username, leak date
with a "Recent" mark for the last 30 days, discovery date, status, severity),
a title row with the count once, Reset, Refresh and Export, and Add filter for
status, severity and kind of source, whatever the source is called (several values each, every filter a removable
chip). "Group by" shows the same leaks grouped by identity; that view reads
`GET /credentials/identities`, which takes the search and the status only, so
only those apply there. A row, a phone card and a CSV export never carry the
secret: only the detail sheet shows the mask, and the plaintext stays behind
the reveal endpoint.

## Key files

- `pkg/domain/credential/secret.go`: protector, fingerprint recipes, re-key outcomes
- `internal/infra/postgres/credential_fingerprint_rekey.go`: start-up re-key and reversal
- `internal/app/leakedsecretpolicy/`: platform default and per-organization resolver
- `internal/app/integration/credential_import.go`, `internal/app/exposure/service.go`: write paths
- `internal/infra/http/handler/tenant_credential_settings.go`, `admin_platform_settings_handler.go`: routes
- `web/src/app/(dashboard)/settings/leaked-credentials`, `web/console/src/app/(console)/system/leaked-credentials`: UI
