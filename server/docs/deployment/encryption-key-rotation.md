# Rotating APP_ENCRYPTION_KEY

`APP_ENCRYPTION_KEY` is used in two ways, and a rotation has to handle both:

1. **It encrypts stored secrets** (AES-256-GCM). `cmd/rekey` re-encrypts all
   of them with the new key in one transaction.
2. **It keys hashes.**
   - The leaked-credential fingerprint (keyed per organization from the key)
     and the scanner-template signature can be recomputed from data the
     database holds, so `cmd/rekey` recomputes them too.
   - The hashes of `oct_` API keys, SCIM tokens and sensor keys are one-way
     and cannot be recomputed without the token. The server keeps verifying
     them with the old key while it is listed in
     `APP_ENCRYPTION_KEY_PREVIOUS`, and re-hashes each one with the new key
     the next time it is used.
3. **It is the source of derived secrets** when their variables are unset.
   The session secret (`AUTH_JWT_SECRET`) and the OAuth state secret are
   derived from it, so a rotation **signs every user out** (and fails any
   social sign-in in flight). To rotate the encryption key without that, set
   `AUTH_JWT_SECRET` to its own value (`openssl rand -hex 64`) before the
   rotation; it then no longer follows the key.
4. **It is the source of keys that sensors hold.** Three keys the platform
   uses towards sensors are derived from it, and sensors keep a copy outside
   the platform. A new encryption key gives them new values, and nothing on
   the platform tells you a sensor stopped trusting it. See
   [Keys sensors hold](#keys-sensors-hold) below; `rekey -apply` refuses to
   change them while sensors hold them.

## Keys sensors hold

| Key | Kept by | What a sensor does with it | If it changes |
|---|---|---|---|
| Content signing keys (one for the platform, one per organization) | `APP_CONTENT_SIGNING_KEY` | Every paired sensor receives them when it is paired and accepts a content pack only when one of them signed it. | Every paired sensor refuses new content packs until it is paired again. |
| Template signing keys (one per organization) | `APP_TEMPLATE_SIGNING_KEY` | An operator copies the organization's key into `SENSOR_TEMPLATE_SIGNING_KEYS` on a sensor that does not verify signed jobs; that sensor accepts custom templates only when the key signed them. | Those sensors refuse custom templates until the setting is updated. |
| Sensor pairing key | nothing yet: it always follows the encryption key | A sensor checks it while pairing; a sensor started with `SENSOR_PLATFORM_KEY` pairs only with that key. | Paired sensors keep working. Pairing requests in progress must start again, and `SENSOR_PLATFORM_KEY` must be updated where it is set before that sensor pairs again. |

While `APP_CONTENT_SIGNING_KEY` or `APP_TEMPLATE_SIGNING_KEY` is unset, its
keys are derived from `APP_ENCRYPTION_KEY`. Keep them before the rotation by
setting both variables to the values the current key derives (step 0 of the
runbook): the keys stay exactly the same, so sensors notice nothing, and from
then on they no longer follow the encryption key.

`rekey -apply` checks this before it writes anything. It refuses (exit 4)
when a sensor holds a key that the rotation would change and that its
variable could keep:

- the content keys, while `APP_CONTENT_SIGNING_KEY` is unset (or not a valid
  key) and a paired sensor that is not revoked exists;
- the template keys, while `APP_TEMPLATE_SIGNING_KEY` is unset (or not a
  valid key) and a sensor that is not revoked belongs to an organization with
  custom templates.

The refusal names the keys and the steps below. The dry run prints the same
list without refusing, and so does an apply that goes ahead. The pairing key
is listed but never refuses, since no variable can keep it yet.

To rotate anyway, accepting that every listed sensor must be paired again
(and `SENSOR_TEMPLATE_SIGNING_KEYS` updated where it is set), add
`-accept-sensor-re-pair` to `rekey -apply`.

`rekey` reads both variables from its own environment. Run inside the API
container, as below, it sees the values the API runs with.

## What is covered

The list lives in `internal/app/rekey/rekey.go`. It was enumerated from every
`EncryptString`, secret-store and keyed-HMAC call site in the code.

| Location | What it is |
|---|---|
| `integrations.credentials_encrypted` | integration credentials (Jira, SCM, notification channels, ...) |
| `integrations.metadata.webhook_secret_encrypted` | Jira webhook secret |
| `integrations.metadata.signing_secret_encrypted`, `signing_secret_previous_encrypted` | outbound webhook signing secrets (current, and the previous one during a rotation overlap) |
| `integration_scm_extensions.webhook_secret_encrypted` | SCM webhook secret |
| `tenant_identity_providers.client_secret_encrypted` | organization SSO client secret |
| `platform_identity_provider.client_secret_encrypted` | platform admin IdP client secret |
| `admin_idp_login_states.code_verifier_encrypted` | in-flight admin IdP logins |
| `admin_credentials.mfa_secret_encrypted` | admin console TOTP secret |
| `user_mfa.secret_encrypted`, `pending_secret_encrypted` | user TOTP secrets |
| `settings.value_json.access_key`, `secret_key` (`storage_config`) | tenant file-storage credentials |
| `content_sources.credential_encrypted` | credential of a rule source |
| `sso_pending_changes.secret_encrypted` | SSO client secret of a change that waits for an owner's approval |
| `proxy_endpoints.credentials_encrypted` | sign-in of a scan proxy |
| `bounty_programs.sync_token_encrypted` | API token of a bug bounty program |
| `durable_jobs.payload` (`invitation_email`) | invitation e-mails not sent yet |
| `tenant_ai_settings.key_enc`, `headers_enc` | key and extra headers of an organization's own AI provider |
| `platform_settings` `ai.platform`: `key_encrypted`, `headers_encrypted` | key and extra headers of the platform's AI provider |
| `exposure_events.details.secret_value_enc` (+ `secret_fingerprint`) | leaked-credential secret |
| `exposure_events.details.extra_enc` | extra fields of a leaked credential that may hold a secret |
| `credentials.encrypted_data` | secret store (template sources and other stored credentials) |
| `scanner_templates.signature_hash` | template signature (recomputed) |

Each value gets exactly one of these outcomes:

- **Re-encrypted**: the old key opens it, and it is rewritten under the new key.
- **Already new**: the new key already opens it. It is left alone, so the tool
  can safely be run again.
- **Not ciphertext**: the value is too short to be AES-GCM output, or is not
  base64. No key opens it, the server's included. It is listed and left
  unchanged.
- **Failed**: it looks like ciphertext, but neither key opens it. Any failure
  rolls the whole run back.

The run also sweeps every text, bytea and jsonb column for values the old key
still opens, in every schema of the database (an extension's own schema
included, not only the core one). If it finds any, the column is a location
this list does not cover, and the run fails and nothing is committed. A table
the connecting role may not read is reported the same way, since it cannot be
proved free of old-key values: run `rekey` as the schema owner.

Plaintext values left over from before encryption was configured count as
failures. Run `cmd/encrypt-credentials` first if there are any.

The server fails closed on a stored integration credential or webhook secret
that no configured key opens: it is never used as is (that would send
ciphertext, or an unencrypted secret, to the upstream service). Such an
integration reports "stored credentials cannot be decrypted with the
configured key" until the value is re-entered, re-keyed (old key back in
`APP_ENCRYPTION_KEY_PREVIOUS`, then `rekey`) or, for a plaintext row,
encrypted with `cmd/encrypt-credentials`. A Jira webhook secret that does not
open verifies no webhook until it is rotated.

Not re-keyed, and not affected: `findings.type_details.secret.fingerprint`,
the keyed fingerprint of a secret finding. Its key comes from its own variable,
`FINGERPRINT_KEY` (required outside development), so rotating
`APP_ENCRYPTION_KEY` never changes a secret's identity. **Never rotate
`FINGERPRINT_KEY`**: the secret itself is never stored, so the fingerprints
cannot be recomputed, and a secret seen again would open a second finding.
Back it up with the database.

Generate it with `openssl rand -hex 32` and keep it in the same mode-600 `.env`
as the other secrets. Never print it or pass it as an argument. The Compose
installer's [recovery kit](recovery-kit.md) holds both keys.

**Existing installs.** Fingerprints written since the keyed fingerprint was
introduced were made with the value `APP_ENCRYPTION_KEY` had then. Set
`FINGERPRINT_KEY` to the current `APP_ENCRYPTION_KEY` value (the same string)
before the first start with this version: every stored fingerprint stays
valid and nothing is duplicated. After that the two keys are independent, and
the encryption key may be rotated by the runbook below. A retired encryption
key value that is reused as `FINGERPRINT_KEY` stays a live secret: keep it as
protected as the current keys. If the encryption key
was already rotated since secret findings were stored, set `FINGERPRINT_KEY` to
the value in force when they were fingerprinted if you still have it; otherwise
the old fingerprints cannot be verified and a secret seen again may open one
new finding.

## Runbook

The keys are passed through the environment only. Never put them in
arguments, and never echo them. `rekey` reads the server's `DB_*` variables
when `DATABASE_URL` is unset, so it runs unchanged inside the API container.

0. **Keep the keys sensors hold.** Skip this when `APP_CONTENT_SIGNING_KEY`
   and `APP_TEMPLATE_SIGNING_KEY` are both set already. With the tool from
   step 3:

   ```sh
   export REKEY_OLD_KEY=...                        # the current key; in your shell, not in history
   mkdir -m 700 /root/signing-keys
   /tmp/rekey -write-signing-keys /root/signing-keys
   ```

   It needs no database. For each of the two variables that is unset it
   writes the value the current key derives into a file of that name (mode
   600, never overwritten) and prints only the file names. Add each value to
   the same mode-600 `.env` as the other secrets
   (`APP_CONTENT_SIGNING_KEY=<file content>`, `APP_TEMPLATE_SIGNING_KEY=...`),
   recreate the API, check that a content pack still reaches a sensor, then
   delete the files (or keep them as protected as the encryption key). The
   keys are the same as before, so nothing changes for sensors.
1. **Back up the database** (`pg_dump -Fc`), and keep the old key somewhere
   safe until step 7.
2. **Generate the new key**: `openssl rand -hex 32`. Store it the way the
   other secrets are stored, for example a mode-600 `.env`.
3. **Build the tool** from a checkout that contains it:
   `cd server && CGO_ENABLED=0 go build -o /tmp/rekey ./cmd/rekey`. Then copy it
   into the API container: `docker cp /tmp/rekey <api-container>:/tmp/rekey`.
4. **Dry run.** It re-encrypts inside a transaction, prints the counts, and
   rolls back:

   ```sh
   export REKEY_OLD_KEY=...  REKEY_NEW_KEY=...     # in your shell, not in history
   docker exec -e REKEY_OLD_KEY -e REKEY_NEW_KEY <api-container> /tmp/rekey
   ```

   Check that every location shows the expected count and that `FAILED` and
   `UNLISTED` are empty, and read the list of keys sensors hold that would
   change (none after step 0). Exit status 0 means it would commit.
5. **Apply**: the same command with `-apply`. Exit status 4 means it refused
   because sensors hold keys the rotation would change (see
   [Keys sensors hold](#keys-sensors-hold)); nothing was written.
6. **Switch the server.** Set `APP_ENCRYPTION_KEY=<new>` and
   `APP_ENCRYPTION_KEY_PREVIOUS=<old>`, then recreate the API container.
   - With the previous key listed, values the old key encrypted stay
     readable, and old API keys, SCIM tokens and sensor keys keep
     authenticating.
   - The server logs a warning while a previous key is configured.
   - Verify each item: integrations test-connect, admin console TOTP sign-in,
     user 2FA, SSO sign-in, stored credentials (template-source sync),
     leaked-credential reveal, a sensor heartbeat, a content pack reaching a
     paired sensor and an `oct_` API key.
7. **Let the tokens move over, then drop the old key.**
   - An API key, SCIM token or sensor key that authenticates through the
     previous key is **re-hashed with the current key on that request**.
     The write is a compare-and-swap on the old hash, so a concurrent
     regenerate or revoke wins. Each hash also records which key made it
     (`key_pepper_id`, migration 000264).
   - Sensors heartbeat constantly, so they move within seconds. API keys and
     SCIM tokens move on their next use.
   - Watch the count. The server logs it at start-up while a previous key is
     set, and `rekey -status` prints it any time (exit 3 while above zero):

     ```sh
     docker exec <api-container> /tmp/rekey -status
     ```

   - When the total is 0, remove `APP_ENCRYPTION_KEY_PREVIOUS` and recreate
     the API.
   - Make a new [recovery kit](recovery-kit.md) (`./openctem recovery-kit
     create` in the Compose deployment) and check it with `./openctem
     recovery-kit verify <kit>`: the old kit holds the old key. Keep the old
     kit until no backup made before the rotation is needed any more.
   - Tokens that are never used again cannot be moved: a hash is one-way, and
     re-hashing needs the token itself. Revoke them, or re-issue them to their
     owners (`rekey -status` counts only tokens that can still authenticate).
   - Until the previous key is removed, anyone holding both the old key and a
     database copy can brute-force the not-yet-moved hashes offline.

### Without a grace period

`APP_ENCRYPTION_KEY_PREVIOUS` is optional. Nothing requires it: without it,
the server simply knows only the new key. To switch with no grace period
(the path taken on the live deployment, 2026-10-02):

1. Run steps 1-6 as above, with the old key in `APP_ENCRYPTION_KEY_PREVIOUS`
   only for the next step.
2. Re-issue every sensor key you want to keep:
   - a sensor's own renewal (`POST /api/v2/sensor/keys`, which it can still
     reach because the previous key verifies it), or
   - an administrator's regenerate-key, followed by installing the new key on
     the sensor.

   Either way, the new key is hashed with the new pepper.
3. Remove `APP_ENCRYPTION_KEY_PREVIOUS` and recreate the API.
4. Every `oct_` API key and SCIM token issued under the old key, and every
   sensor key not re-issued in step 2, stops authenticating. Re-issue the ones
   still needed. Run `rekey -status` before step 3 to see what will be left
   behind.

The server may also run step 6 before step 5. Because it reads both keys,
nothing breaks while the rows are still under the old key. Run `rekey` before
removing the previous key.

`APP_ENCRYPTION_KEY_PREVIOUS` takes a comma-separated list. Each entry is
detected by length like the main key (64 hex, 44 base64, 32 raw). An entry
equal to `APP_ENCRYPTION_KEY` is refused at start-up.

Transient state that is not re-encrypted: SSO/OIDC `state` parameters are
encrypted with the key while a sign-in is in flight. A sign-in that started
before the restart in step 6 and finishes after it still works while the
previous key is listed.

Queued ingest payloads are not re-encrypted either: CI results and file
imports waiting in `ingest_payloads`, and sensor report segments waiting in
`ingest_jobs.payload`, are sealed under a key derived per tenant from the key
and tagged with its key id. They open under a key listed in
`APP_ENCRYPTION_KEY_PREVIOUS`, and they are deleted once applied. Keep the
previous key until the ingest queue has drained (no pending, failed or dead
ingest job older than the restart); a queued item whose key was removed is
not applied and the sender re-sends it.

## Legacy secret fingerprints

Secret findings created before the fingerprint was keyed with a server secret
carry a value computed from the tenant id alone. It cannot be verified, and
anyone who knows the tenant id can use it to test a guessed secret offline.
A finding only gains a fingerprint while it has none, so these values would
stay for ever. Clear them with the `refingerprint` tool (in the API container):

```
refingerprint -clear-legacy-secret-fingerprints            # dry run: counts
refingerprint -clear-legacy-secret-fingerprints -apply
```

- It clears `type_details.secret.fingerprint` of the findings created before
  the keyed fingerprint was introduced (`-before <RFC 3339 time>` moves the
  cutoff to when your install first ran the keyed version; `-tenant <id>`
  limits it to one organization). Nothing else on the finding changes.
- It works in batches (`-batch`, default 500), each a short statement that
  skips rows another transaction holds, so it takes no long lock. Run it again
  if it reports rows still held; it is safe to repeat.
- The next sighting of the secret writes the keyed fingerprint. Until then the
  finding has none.
- **One-time duplicate.** A finding without a fingerprint is not recognised as
  the same credential as one that has it. The first sighting of a secret
  that was cleared may therefore open one new finding next to the old one
  (for example when the same secret is found in a second repository). Resolve
  the older finding once it is no longer seen.
- Run `refingerprint -remediation-keys -apply` afterwards, so the remediation
  groups of secrets follow the new fingerprints.

## Secret fingerprints derived from a mask

Until the rotation-group fix, the fingerprint of a secret finding was derived
from the scanner's mask, not from the secret. Every short secret of a
tenant masks to the same word (`REDACTED`) and every AWS key to the same
prefix, so unrelated secrets shared one rotation group and one rotation
suggestion. Since the fix, a rotation group is derived only from the keyed hash
of the raw secret (the producer's `secretHMAC/v1`); a secret reported only as a
mask has no rotation group. Rows written before the fix keep the old value
until you reset them. A mask cannot be turned back into the secret, so the
reset only removes the values. Run it once, right after deploying the fix:

```
refingerprint -reset-mask-secret-fingerprints -before <deploy time, RFC 3339>            # dry run: counts
refingerprint -reset-mask-secret-fingerprints -before <deploy time, RFC 3339> -apply
```

- `-before` is required: the time the fix was deployed. A fingerprint written
  at or after it comes from the raw secret and is kept. `-tenant <id>` limits
  the run to one organization; `-json` prints the same counts as JSON.
- For every tenant that has such rows it clears `type_details.secret.fingerprint`
  of secret findings created before `-before`, and removes a stored preview
  that reads `RE…ED` (the word `REDACTED` shortened). The finding page then
  shows no value for them; the next scan that sends a safe preview fills it.
  Nothing else on the finding changes, and only `finding_type = secret` rows of
  the tenant are touched.
- It then re-derives the remediation keys of the changed findings, so they
  leave the shared `rotate:secret:` group and each gets its own rotation task
  (a secret without a keyed hash has no rotation group).
- The output is counts per tenant only: fingerprints cleared, previews cleared,
  and rotation tasks that group more than one affected finding. Those tasks keep
  their history but lose auto-join; nothing is split automatically, so review
  them by hand. An applying run writes one tenant audit entry
  (`findings.refingerprinted`) with the counts.
- It works in batches (`-batch`, default 500) that skip rows another transaction
  holds; run it again if it reports rows still held. Running it again with the
  same `-before` is safe.
