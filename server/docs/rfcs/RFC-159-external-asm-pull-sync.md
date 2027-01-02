# RFC-159: External attack-surface scanning outside the network, results inside

| | |
|---|---|
| Status | Accepted (2026-12-02). Platform side shipped: links, pairing, scope documents, the relay job, sealed object uploads, page processing and the ingest rules. Planned: the console page, key rotation, scope suggestions, "needs a second look" for edge evidence, the directory import page, the hosted mailbox |
| Scope | server (edge links, relay jobs, ingest), contract (`syncfeed`), sdk-go (`pkg/mailbox`, `pkg/edgesync`), sensor (`edge` mode, relay provider) |
| Architecture | [external-asm-sync.md](../architecture/external-asm-sync.md) |
| Related | RFC-142 (feed relay), RFC-040 (platform and sensor distrust), RFC-036 (attribution), RFC-054 (scope join), RFC-043 (identity) |

## 1. Problem

Some organizations want their internet-facing assets scanned from the internet, by a sensor on a host outside their
network, and want the results in the platform that runs inside the network. Three rules come with that wish:

- the inside calls out and pulls; nothing pushes in, and nothing listens on the inside;
- nothing internal leaves: no internal names, no internal addresses, no identifiers of the platform;
- the outside part is replaceable: another attack-surface product must be able to feed the same platform through an
  adapter, with no platform change.

## 2. Decision

1. **One contract.** `sync-feed/v1` (contract module `github.com/openctemio/contract/syncfeed`) is the only thing the
   platform understands from the outside: signed, sealed, sequenced pages of CTIS reports plus "gone" entries, and
   one scope document going the other way. The platform never knows which product made a page or how it travelled.
2. **A mailbox nobody listens on.** The edge writes pages to a mailbox the organization owns and reads scope
   documents from it. One of the organization's relay sensors reads the pages and writes the scope documents in a
   signed `connector_sync` job (tool `edge_sync`). The default mailbox is an S3-compatible bucket; without one, an
   HTTPS outbox bound to a WireGuard interface; a public HTTPS outbox with pinned mTLS and an address allow-list is
   allowed with a warning; a plain directory serves air-gapped sites.
3. **End-to-end protection.** Each object is signed by its writer (Ed25519, pinned at pairing) and sealed to its
   reader with HPKE (ML-KEM-768 + X25519, HKDF-SHA256, ChaCha20-Poly1305). Signature and HPKE info bind kind, link and
   sequence number; each object names the previous one's digest; the reader accepts only the next sequence. The
   mailbox, the relay and anything in between can delay or drop objects, never read, forge, replay or reorder them
   unnoticed.
4. **The relay adds no trust.** It holds no link key and carries opaque bytes. The platform opens every object with
   the link's keys and checks the edge's pinned signature itself. The platform makes no outbound connection.
5. **Only the public scope leaves.** The scope document holds public roots, public ranges, exclusions, the subset the
   organization allows active checks on, the pace, the last page applied, a resync flag and an expiry. Internal
   entries are left out and listed in the console; the contract refuses a document that still holds one.
6. **Evidence, never authority.** Edge reports enter through the existing ingest under a new binding (`edge`): the
   channel is `integration`, the tool is `edge:<adapter id>`, the sender is the link. The edge never widens scope,
   never authorizes a scan, never confirms ownership alone (new attribution rule `edge_reported`, 0.60, medium), never
   changes an existing asset, never reopens a finding a person resolved, never moves another source's scan identity,
   and "gone" marks only the edge's own source record stale.
7. **Pairing: one code, one host, one approve.** The console shows a code and one install command; the edge reads the
   offer sealed under the code and answers with a hello; a person types the 12-digit check the edge printed into the console (which does not show it);
   a person approves with step-up. No shared secret, no bearer token.

## 3. Platform design

### 3.1 Data

- `edge_links` (tenant-scoped): the link id (16 random bytes), the mailbox name (a label the relay host maps to its
  own settings, never a URL or a credential), the relay sensor, the status (`pairing`, `awaiting_approval`, `active`,
  `revoking`, `revoked`, `failed`), the platform's signing seed and decryption key encrypted at rest with the
  application key and bound to the tenant and the row (rekey registry), the keyed hash of the pairing code, the
  pending hello, the pinned edge keys, the cursor of both streams, the index, the resync flag, the open job, error
  classes and counts. At most 5 live links per organization and 5 new links an hour.
- `edge_sync_objects`: the sealed objects the relay uploaded for one open job (at most 34), deleted once applied.
- `finding_source_records.stale_at` / `stale_reason`: the edge's own record of a finding goes stale when the edge
  stops seeing it; a new sighting clears it.

Migrations `20261205040207_edge_links` and `20261205040208_edge_links_validate` (validates the
`stale_reason` CHECK that the first adds NOT VALID). `edge_links.version` is the optimistic-concurrency
counter: every full-row write names the version it read, a revoked or failed link never changes again, and the
controller re-reads a link right before each pass. A link waiting for approval fails after 24 hours. When the
organization's scope has no public entry left, the next scope document is an idle one (one root, excluded in the
same document), so the edge touches nothing until a real scope returns.

### 3.2 Console API

Under `/api/v1/integrations/edge-links`, session only (API keys refused), `integrations:read` to read,
`integrations:manage` plus step-up to create, approve and revoke; create, approve and revoke are critical audit
events. Responses never carry key material; the pairing code is returned once, by create.

### 3.3 Relay job and uploads

Every 15 minutes (±20 %) per link, at most one open job: `connector_sync` for the relay sensor with the payload
`{"scanner":"edge_sync","provider":"edge","mailbox":<name>,"ferry":{token,after,max_pages,max_bytes,hello,put}}`.
The token is a hash of the link id; the relay never learns the id. The relay uploads each object it fetched with
`PUT /api/v2/sensor/commands/{command_id}/sync-objects/{kind}/{seq}` (signed request, the sensor's own open job,
sha-256 digest, at most `syncfeed.MaxObject` bytes) and completes the job with `{put:[...], more:bool}`.

### 3.4 Processing

On completion, in order, failing closed: the hello (pairing only: `OpenHello`, status `awaiting_approval`, never
automatic), the index (`OpenIndex`, an older one ignored, a first page past the cursor sets resync), then the pages
from the cursor: `Open`, `Cursor.Advance`, `DecodePage`, each report through the strict CTIS decoder, internal
assets and their findings dropped and counted, then the ingest. A refused page stops the cycle at that page, records
an error class, and on a signature, chain or open failure raises a critical audit event and an organization alert
(once per change of class). A hole sets resync; the next scope document asks the edge for a snapshot. The cursor
moves after the page's reports are stored; a crash re-applies at most that page, and re-applying is idempotent.

## 4. Threat model

| Threat | Control | Test |
|---|---|---|
| Inbound to the inside | nothing listens on the inside; the relay dials out in a signed job | sensor listen guard; no platform mailbox client |
| Internal data leaves | only the scope document leaves; internal entries left out and refused by the contract | `TestScopeLeavesOutInternal`, contract `TestBuildScopeLeavesOutInternal` |
| Forged page | edge key pinned at approval; signature checked by the platform | `TestPages_ForgedReplayedAndGapAreRefused` |
| Replay, rollback, reorder | sequence bound in signature and HPKE info; hash chain; next-only cursor; upload window | `TestPages_RolledBackPageWithValidSignatureIsRefused` |
| Pairing interception | offer sealed under an 80-bit code; 12-digit check compared by a person; step-up | `TestPairing_HelloNeedsApprovalAndTheRightCheck` |
| Another organization's link or relay | tenant from the session or the sensor key; every query tenant-scoped | `TestEdgeLink_OtherTenantGetsNotFound`, `TestCreate_RelayOfAnotherTenantIsRefused`, `TestEdgeSyncUpload_OnlyTheAssignedSensorOfTheTenant` |
| Edge widens scope or authorizes a scan | `edge_reported` is medium and never confirms alone; the active gate is unchanged | `TestActiveGate_EdgeReportedNameIsNotScanAuthorized` |
| Edge closes or hides findings | no resolve; "gone" marks only the edge's own record; people win | `TestEdgeIngest_OneFindingTwoSourcesScanIdentityKept`, `TestEdgeIngest_PersonsDecisionStands` |
| Edge impersonates another source | `edge:` tool names reserved; the edge binding is the platform's only | `TestEdgeIngest_EdgeToolNamesAreReserved` |
| Key disclosure through the API | views carry no key material; keys bound to their row | `TestNoKeyMaterialInResponses`, `TestKeysBoundToTheirRow` |
| Compromised edge | holds only the public scope and its results; can lie (evidence) or stop (lag); revoke in one action | `TestRevoke_StopsSchedulingAndWipesKeys` |

## 5. Owner decisions

Adopted as recommended: S3 bucket default, WireGuard outbox without a bucket, public outbox with warning; the edge
works autonomously on a signed scope; `edge_reported` 0.60 medium, never confirms alone; scope expiry 30 days (90 at
most); pairing code entered on the edge host, `SENSOR_EDGE_PAIR=deny` for strict sites; "gone" is stale on the
edge's own record only; at most 5 links per organization and per edge; mailbox retention 30 days; pull cadence 15
minutes with ±20 % jitter.
