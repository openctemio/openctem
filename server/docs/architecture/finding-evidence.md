# Finding evidence

> What a tool actually sent and received when it detected a finding, or
> re-checked it in a retest: the request, the response, where the check
> matched, what it extracted, and a command that reproduces it. Masked by
> default; secret values are revealed on demand, with a permission, a recent
> sign-in and an audit record. Design and decisions:
> [RFC-057](../rfcs/RFC-057-finding-evidence-and-retest.md).

## Model

One **item** is one piece of proof, tool-agnostic (the CTIS 2.0
`evidence_items[]` shape, `pkg/domain/evidence.Item`):

| Kind | Body |
|---|---|
| `http_exchange` | `http.request` (method, URL, version, headers, body, encoding, truncated, size) and `http.response` (status, reason, headers, body, truncated, size, time) |
| `raw_text` | `text`, `protocol` (dns, tls, ssh, banner, ...) |
| `command_output` | `command`, `exit_code`, `text` |
| `file_excerpt` | `file` (path, lines, snippet) |
| `screenshot` | `artifact` (media type, sha256, size, ref) |
| `curl` | `text` (a tool's own reproduction command) |
| any other `[a-z0-9_.-]{1,64}` | kept; its JSON becomes `text` and is shown as text, never refused |

Every item may carry `match[]` (request or response; status, header, url or a
body byte range; the matcher name), `extracted[]`, `label`, `captured_at`,
the tool's `content_sha256` and `sensitive[]` (spans the tool marked, by JSON
pointer and byte range).

A tool sends its proof as CTIS 2.0 `finding.evidence_items` (any tool, the
third-party tier included; the ctis importers fill them for nuclei, SARIF
`webRequest`/`webResponse`, HAR and ZAP files). An unknown kind is kept with
its fields as text. A tool that predates them sends finding properties
(`request`, `response`, `curl_command`, `extracted_results`,
`matcher_name`, the nuclei sensor before CTIS 1.6, which became `evidence_items` in 2.0); ingest turns those into
an `http_exchange` (raw HTTP parsed, the URL made absolute from the
matched-at) and a `curl` item, and highlights the extracted values in the
response body. When a finding carries both, `evidence_items` wins.

nuclei masks `Authorization` and `Cookie` itself (`***`, no option turns it
off): those values never reach the platform and are shown as the tool's mask,
not as revealable placeholders. Everything else in the exchange (query and
body parameters, `Set-Cookie`, custom key headers) arrives and is masked and
kept for reveal by the platform.

### Role, order and the evidence version

Each stored item also has a **role** (what it shows the reader) and a
**position** (where it sits):

| Role | Meaning |
|---|---|
| `baseline` | normal behaviour, for comparison |
| `proof` | the issue itself |
| `verification` | the check that the fix works |
| `supporting` | anything else (the default) |

A new item is `supporting` at position 0. The list is ordered by position
(ascending), then newest first, so a finding nobody has ordered reads as it
did before. A person with `findings:write` sets a role or moves items; a
sensor cannot (the CTIS contract is unchanged).

`findings.evidence_version` counts every change to a finding's evidence: an
item added, removed (retention or pruning included), re-roled or reordered.
Statement-level triggers on `finding_evidence` bump it once per finding per
statement, so no write path can forget to. The bump does not change
`findings.row_version`: a full-row write of the finding that began before an
evidence change still lands. A write-up of the finding stores the version it
was written against, so a reader can see "evidence changed since this
write-up".

### Pentest write-ups

A pentest finding's write-up (the finding text in `source_metadata`) stores
`writeup_evidence_version`, the evidence version it was saved against. The
single-finding reads return `evidence_version`, `writeup_evidence_version`,
`writeup_stale` (the evidence moved on) and `proof_evidence_count`. A save
(`PUT /api/v1/pentest/findings/{id}`) may carry `evidence_version`, the
version the author opened; when the finding has a newer one the save is
refused with 409 `CONFLICT` and changes nothing. A save without it lands and
records the current version. The check and the write are two steps: evidence
that changes between them leaves the stored version older than the evidence,
so the finding shows as stale, never the other way round. A finding's
evidence version is read under the tenant and the caller's campaign access
(a non-member gets 404 and no version).

### Written text of a pentest finding

People paste whole requests into the description, the proof of concept, the
steps to reproduce, the impact and the remediation, so those texts hold cookies
and tokens too. The stored text stays as written. `pkg/pentesttext` is the one
place it is read through, for the sources `pentest`, `bug_bounty` and
`red_team`:

- The finding and pentest APIs, the CSV export, the reports, tickets, MCP, the
  assistant, AI triage and notifications show `«secret:kind__mark#n»` in place
  of a value. Header names, addresses, parameter names and the lines around it
  stay.
- The mark is five letters of a keyed hash of the finding and the value, with a
  key derived from `APP_ENCRYPTION_KEY`. A placeholder therefore names one
  value: it stays the same when the text around it changes, it says nothing
  about another finding, and once somebody replaces the value it names nothing.
- A value shorter than four characters is not hidden: replacing it would change
  other words too. The finding form and the list of hidden values under a text
  say so.
- E-mail addresses are shown as in evidence: `***@example.com`. They cannot be
  revealed.
- A text the detector cannot check is held back, never shown as stored.
- Saving puts the values and addresses back from the stored text. This needs
  `If-Match`. Refused with 400: a placeholder the finding does not have (never
  had, or someone replaced the value meanwhile, even when the save names the
  newest version), one moved to where its value would be shown, and a
  `***@example.com` in a changed text that could be one of several addresses.
  Whether a placeholder stands where its value is hidden is decided with random
  values in place of the hidden ones, so a refused save, which leaves no trace,
  answers a guess typed elsewhere in the text the same, right or wrong.
- A value is hidden wherever it stands in the finding, with the same placeholder.
  An editor who saves a guess therefore sees whether it was the hidden value.
  Such a save is a new version of the finding on its timeline, and the guess
  stands in the text the team reads.
- `POST /api/v1/findings/{id}/hidden-text/reveal` returns values behind the same
  permission, step-up, limit and audit as evidence. The client of the campaign
  gets 404, also on a finding published to them.
- `findings.message` of a new pentest finding is its title. Old rows hold a copy
  of the description: code masks it, lists built in SQL show the title.
- Search and the `description` filter leave out a description that has a hidden
  value or address, since a match would tell that it is there. Other
  descriptions and all titles are searched. A save records in
  `finding_text_checks` whether the description hides something, with a digest of
  the text it checked. No record, or one of another text, counts as hiding. The
  search asks the function `finding_text_is_open`, never a subquery: that would
  take the parallel plan away from every search. The
  `finding-text-checks` controller (every 15 minutes) checks what no save did:
  older, imported and merged findings. After a change of the rules that hide
  values, raise `textCheckRules` so every text is checked again. The function builds the
  digest of `TextDigestSQL` itself: another part of the text needs a new
  migration for the function.
- `tools/lint/pentesttext` fails when a function that is not in its allowlist
  reads the stored text.

Not covered: report files, notifications, tickets and messages made before.

### Recorded request/responses

A request/response a person records on a finding goes through the same
service as tool evidence and is stored as an `http_exchange` item with
origin `manual` (migration `20261030053915_finding_evidence_manual_origin`).
The writers are the pentest finding create and update
(`request_responses` on `POST /api/v1/pentest/campaigns/{id}/findings` and
`PUT /api/v1/pentest/findings/{id}`), the Burp Suite import, and the
MCP `draft_pentest_finding` tool. Two entry shapes are read
(`evidence.FromRequestResponse`): raw (`request` and `response` as HTTP/1.x
text, `url` for a path-only request line; a base64 Burp message is decoded
first so the masking can read it) and structured (`method`, `url`,
`request_headers`, `request_body`, `response_status`, `response_headers`,
`response_body`; `notes` becomes the label).

- Nothing of an entry is kept in the finding: `findings.metadata` never holds
  `request_responses`, so the finding responses, lists, exports, reports,
  notifications, tickets and the MCP tools never carry it, and an AI model gets
  it only as described in "AI models" below. Readers use `GET /api/v1/findings/{id}/evidence-items` (masked) and
  the audited reveal, like any evidence.
- Unlike scan evidence, a failure is returned to the writer (400 for a bad
  entry, the cap or the daily budget). With no evidence service wired, a
  write with request/responses is refused rather than kept in clear.
- At most 50 manual items per finding; an entry already stored on the
  finding (same content hash) is skipped, so resending the same exchange is
  harmless. An entry that holds placeholders (a masked item sent back) is
  refused: its secret values are not in it.
- A new finding's write-up is saved against the evidence its request/
  responses make (`writeup_evidence_version` follows), so it is not stale.
- Manual items are part of the write-up: the 365-day age retention does not
  delete them (they go with the finding). Their secret values still expire
  with `secret_retention_days`, after which only the masked item remains.
- Entries written before this change are moved at API start-up
  (`evidence.Service.MoveLegacyRequestResponses`, batched, `SKIP LOCKED`,
  idempotent): masked, encrypted, stored as manual items, and the key is
  removed from `findings.metadata` in the same transaction. The move keeps
  `row_version` (a storage move is not an edit an editor must lose to) and
  keeps a current write-up current. It is one-way: the migration's down step
  never writes values back to the finding.
- The move also runs on every tick of the hourly evidence retention sweep, and
  the finding repository drops `request_responses` from the metadata of every
  create and update: an edit loaded before the move, or an old replica during
  a rolling deploy, cannot put the values back in clear. Each finding is moved
  in its own savepoint; one that fails is skipped and counted (logged without
  values) and the rest go on. A pentest create checks the daily evidence
  budget and the entries before the finding row is written, so a refusal
  leaves no finding behind to be duplicated by a retry.

## Ingest flow (`internal/app/evidence`)

1. **Normalize** (`evidence.Normalize`): valid UTF-8, no NUL, single-line
   fields without control characters; caps per part (body 64 KiB, keeping
   the window around the first match when cut; text 64 KiB; headers 100 and
   32 KiB per message; 20 extracted values; whole item 256 KiB, the DB
   refuses more); match ranges outside the stored body are dropped.
2. **Hash**: to recognize the same item when it arrives again, the platform
   stores a hash of the normalized item, keyed per organization (from
   `APP_ENCRYPTION_KEY`; previous keys are compared too). Once a previous key is
   removed, an item stored under it may be kept once more. The key and the
   stored hash are never returned. `content_sha256` in the API is the sha256 of
   the masked item in the same answer. The tool's own hash is not kept.
3. **Mask** (`evidence.Mask`), always, whatever the tool marked:
   - headers: `Authorization` / `Proxy-Authorization` (scheme kept), every
     `Cookie` and `Set-Cookie` value (names kept), `X-Api-Key` and the other
     key, token, session, auth, signature and credential headers;
   - URLs (request, `Location`, `Referer`, in text): userinfo password,
     token-like query parameters;
   - bodies and text: form fields and JSON keys with secret names,
     `name=value` assignments, `Bearer`/`Basic` credentials, and credential
     shapes (JWT, AWS keys, GitHub, GitLab, Slack, Google, Stripe keys,
     private-key blocks); a base64 body that is UTF-8 text is decoded first;
     the shared finder (`safetext.FindSecrets`) decides here, and only the
     value goes: the next parameter, form field or page element stays;
   - the tool's `sensitive[]` spans.
   Each value becomes `«secret:kind#n»` **everywhere** in the item (echoes in
   the response, the curl command, extracted values), the same value the same
   placeholder; body match ranges move to where the matched text sits after
   masking.
   - E-mail addresses (personal data, research/292) are masked last, in every
     free string and header value: the local part becomes `***`, the domain
     is kept (`***@example.com`, URL-encoded `***%40example.com`;
     `safetext.MaskEmails`). They are never stored, not even encrypted. Ingest
     already masks them in the whole CTIS finding before anything is stored
     (`internal/app/ingest/email_mask.go`), moving marked spans and match
     ranges with the text; this step covers every other writer (retests,
     uploads).
4. **Encrypt**: each value is AES-256-GCM encrypted with the platform key
   (`APP_ENCRYPTION_KEY`, re-keyed by `cmd/rekey`). The plaintext is bound to
   tenant, item and placeholder (`evidence:v1|tenant|item|placeholder|value`):
   a ciphertext copied to another row does not open.
5. **Store**: `finding_evidence` (masked item, migration 001223) and
   `finding_evidence_secrets` (ciphertexts, expiring). A detection item
   the finding already holds (same content hash) is not stored again.

A secret finding keeps no evidence (its evidence is the leaked value itself).

## Bounds and retention

| | |
|---|---|
| detection items per finding | newest 20 (a repeated item is not stored again) |
| retest-attempt items per finding | newest 20 |
| items per finding per report / per retest attempt | 20 / 5 |
| new items per tenant per 24 h | 20,000 (excess dropped, logged) |
| recorded (manual) items per finding | 50 (a repeated item is not stored again) |
| masked evidence | 365 days (manual items: as long as the finding) |
| encrypted secret values | `settings.evidence.secret_retention_days`, default 30 (1–365) |

The `finding-evidence-retention` controller (hourly) deletes expired secret
values (the item stays, no longer revealable) and items past 365 days,
except recorded (manual) items. It holds the controller lease, so with several API
replicas one replica runs each sweep.
Deleting a finding or a tenant deletes its evidence and secrets (foreign
keys); a finding merge moves the loser's evidence to the survivor.

Stored files (attachments and manual evidence files, under
`{tenant id}/` on the server storage, `STORAGE_LOCAL_PATH` or the
`STORAGE_PROVIDER=s3|minio` bucket, and in the organization's own bucket when
it set one) are deleted when the organization is deleted
(`DELETE /api/v1/tenants/{tenant}`): the whole `{tenant id}/` namespace on every
backend first, then the rows, then the namespace once more for an upload that
raced the delete. If a backend cannot be erased the deletion is refused (503,
audited as a failed `tenant.deleted` on the organization's own log) and nothing
else changes; the owner retries. An organization whose own bucket no longer
accepts its keys fixes the keys, or switches its storage setting back to the
server storage, before deleting.

## API

| Route | Gate |
|---|---|
| `GET /api/v1/findings/{id}/evidence-items[?retest_id=]` | `findings:read` + data scope; masked items, newest first (25), with `curl` built from the masked request, `revealable` placeholders and `secrets_available`; `Cache-Control: no-store` |
| `PATCH /api/v1/findings/{id}/evidence-items/{item_id}` `{role?, position?}` | `findings:write` + data scope; an item of that finding only (404 otherwise); audited (`finding.evidence_updated`) and on the timeline. A pentest finding also needs the campaign's evidence-write rule (member role, tester ownership, campaign not completed) |
| `PUT /api/v1/findings/{id}/evidence-items/order` `{item_ids[1..25]}` | as above; the listed items take positions 0..n-1, the others follow; every id must be an item of the finding |
| `POST /api/v1/findings/{id}/hidden-text/reveal` `{placeholders[≤50], purpose}` | the same gates; values hidden in a pentest finding's written text (see "Written text") |
| `POST /api/v1/findings/{id}/evidence-items/{item_id}/reveal` `{placeholders[≤50], purpose: view\|copy\|copy_curl}` | `findings:evidence:reveal` + data scope + 30-per-user burst (one per 2 s) + step-up; `{values, mask_after_seconds: 60}`, `Cache-Control: no-store`; 410 once the values expired |
| `GET/PUT /api/v1/organization/settings/evidence` | owner/admin |

The list also returns `evidence_version` and `proof_count` (items with the
proof role).

A stored item is looked at again when it is read (`evidence.Shown`): a value
that is still in it is hidden as `«secret:redacted#0»`, in the answer and in
`curl`. The stored item does not change, and nobody can reveal such a value.
The snippet of a web page, the lines of a page change, the reason of a retest
and the address of a detection go through `evidence.ShownText` in the same way.
The page says beside a `redacted` value why it has no Reveal. Two texts of a
watched page are compared with `evidence.CompareText`, so a value that is only
hidden in another way is no change.

A reveal is audited **before** values are returned (`finding.evidence_revealed`:
item, kind, placeholder names, purpose; never values) and adds an
`evidence_revealed` entry to the finding's timeline. If the audit event cannot
be written the reveal answers 503. API keys cannot step up, so they can never
reveal. Nothing else reads these tables: finding lists, the finding detail,
exports, notifications, tickets and webhooks never carry evidence.

### AI models

An AI model gets the masked copy only when an administrator turned it on for
the connection in use (off by default). Login data is taken out once more,
what cannot be cleaned is left out, and records of a retest, pictures and the
separately stored secret values are never read. See
[ai-context-masking.md](ai-context-masking.md) and
[ai-evidence.md](../specs/ai-evidence.md).

## Web

The finding's **Evidence** tab starts with **Tool evidence**: one card per
item with kind, tool, rule, template digest, content hash and time; for an
HTTP exchange, the request line, headers and body and the response status,
headers and body, in a parsed or raw view, the matched part highlighted with
`<mark>`. Everything is React text (`toDisplayBlock`: control and direction
characters shown as escapes), never HTML. Masked values are chips; **Reveal**
(permission-gated, step-up dialog on demand) shows a value inline and masks it
again after 60 seconds; copy and **Copy curl with secrets** go through the
same audited reveal. **Copy curl** and **Download** are masked.

Each card shows its role as a chip and its place in the order. A person who
can write findings changes the role from the card and moves the card up or
down; both use the shared `EvidenceRoleChip`, `EvidenceRoleSelect` and
`EvidenceOrderButtons` (`components/detail/evidence-role.tsx`).

One component (`FindingEvidenceItems`) renders evidence on the Evidence tab,
in the finding drawer and in triage mode. A tool's own `curl` item is folded
into the HTTP exchange of the same capture (records stored within 5 s, same
origin and retest attempt): the exchange already offers **Copy curl**. A
`curl` item with no exchange beside it is kept. The drawer shows one item in a
compact layout: from the newest detection, the most telling kind (HTTP
exchange first), headers folded except a matched one, panes 16 rem tall and
scrolled to the first match, with **All evidence (N)** opening the Evidence
tab. Before this, the drawer showed the first item of the list, which for
nuclei was the curl item (stored after the exchange, so newer), and the
response never appeared there.

## Threat model

| Threat | Control |
|---|---|
| Credentials of a scanned target leak through the UI, exports, notifications, tickets | masked at ingest; plaintext only encrypted in `finding_evidence_secrets`; read only by the reveal route |
| Cross-tenant or out-of-scope read or reveal | tenant-scoped queries; DataScopeGuard 404; the finding is checked in the tenant; ciphertext bound to tenant and item |
| A compromised session or API key exfiltrates secrets | permission + step-up (API keys refused) + per-user rate limit + audit before return + timeline entry + 30-day expiry |
| Hostile tool content (XSS, bidi tricks, huge bodies) | text-only rendering with escapes; caps at ingest; DB size check |
| Storage exhaustion | per-item, per-finding and per-tenant caps; dedup; retention |
| A tester's recorded request/response carries session cookies, tokens, passwords | same masking and encryption as tool evidence; never kept in `findings.metadata`; legacy entries moved and removed at start-up |
| A scanned page or response lists people's e-mail addresses | local part masked at ingest (every tool, every finding member but its identifiers) and again in `evidence.Mask`; the sensor never runs nuclei templates that only harvest personal data |
| Key rotation | `finding_evidence_secrets.ciphertext` is a `cmd/rekey` location |

## Code

| Piece | Where |
|---|---|
| Item, caps, masking, raw HTTP parsing, curl | `pkg/domain/evidence` |
| Service (store, list, reveal, sweep) | `internal/app/evidence/service.go` |
| Ingest | `internal/app/ingest/evidence_items.go` (step 9 of the finding processor) |
| Repository | `internal/infra/postgres/finding_evidence_repository.go`, migration `001223_finding_evidence` |
| Recorded request/responses | `pkg/domain/evidence/manual.go`, `internal/app/evidence/manual.go`, `internal/infra/postgres/finding_evidence_manual.go` |
| Routes / handler | `internal/infra/http/routes/finding_evidence_items.go`, `internal/infra/http/handler/finding_evidence_items_handler.go` |
| Retention | `internal/infra/controller/finding_evidence_retention.go` |
| Settings | `pkg/domain/tenant/evidence_settings.go` |
| Web | `web/src/features/findings/components/detail/finding-evidence-items.tsx`, `web/src/features/findings/lib/evidence-view.ts` |

## Tests

- `pkg/domain/evidence/evidence_test.go`: every secret masked everywhere
  (headers, cookies, URL query, form and JSON bodies, base64 text bodies,
  echoes, curl), names and schemes kept, tool-marked spans, caps and the
  match window, unknown kinds, curl quoting.
- `pkg/domain/evidence/shared_lists_test.go`, `hide_test.go`: the lists of
  samples every masker shares, what stands around a value stays, a stored item
  is hidden when it is read and does not change.
- `internal/infra/http/routes/finding_evidence_items_authz_db_test.go`
  (Postgres, least-privilege role): masked reads, no plaintext in any table,
  cross-tenant and out-of-scope 404, permission 403, step-up and API-key 403,
  one audit row and one timeline entry per reveal and none for a refusal,
  no-store, expiry 410, rate limit 429, retention sweep, finding and tenant
  erasure, ciphertext bound to its item, dedup and pruning.
- `internal/infra/http/handler/pentest_request_response_evidence_db_test.go`
  (Postgres): a pentest finding's request/responses masked in the stored
  item, the finding row, the finding response, the export row, the MCP view
  and the metadata the AI triage and notifications read; secret values only
  encrypted; resend dedup; masked resend 400; another tenant cannot store,
  list or read; the retention sweep keeps manual items; the legacy move
  strips the key, keeps `row_version` and a current write-up, and is
  idempotent.
- `web/.../__tests__/pentest-request-response.test.tsx`: the pentest tab
  renders recorded exchanges from the evidence API and never metadata
  request/response.
- `web/.../__tests__/finding-evidence-items.test.tsx`: hostile HTML and
  scripts rendered as text, match highlighting, no Reveal without the
  permission or after expiry, reveal then re-mask after 60 s, masked curl by
  default and curl with secrets only through a reveal.
