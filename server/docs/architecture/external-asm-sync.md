# External attack-surface sync

An organization can scan its internet-facing assets from the internet, with an **edge sensor** on a host outside its
network, and bring the results into the platform that runs inside the network. The inside calls out and pulls;
nothing pushes in, nothing listens on the inside, and nothing internal leaves. Design: [RFC-159](../rfcs/RFC-159-external-asm-pull-sync.md).

| | Shipped | Planned |
|---|---|---|
| Platform | links, pairing, setup commands, scope documents, relay jobs, sealed uploads, page processing, ingest rules, console API | console page, key rotation, scope suggestions, "needs a second look" for edge evidence, directory import page |
| Contract | `syncfeed` (objects, scope, page, cursor, pairing, index) | |
| Edge and relay | sdk-go `pkg/mailbox` and `pkg/edgesync` (source adapters, page writer, ferry, conformance kit); sensor `edge` mode and relay provider | |
| Mailboxes | S3 bucket, HTTPS outbox (WireGuard or public), directory | hosted mailbox |

## 1. Model

```mermaid
flowchart LR
  subgraph Internet["Internet (a host or cloud account the organization controls)"]
    E[Edge sensor<br/>source adapter + scope check<br/>edge keys 0600]
    M[(Mailbox<br/>l/token/r/… pages<br/>l/token/s/… scope<br/>p/… pairing offer)]
    E -- "write sealed pages, hello, index" --> M
    M -- "read sealed scope documents" --> E
  end
  subgraph Inside["Organization network (no inbound)"]
    R[Relay sensor<br/>collector:edge_sync grant<br/>holds no link key]
    P[Platform<br/>link keys, cursors<br/>open + verify + ingest]
    P -- "signed connector_sync job<br/>(token, cursor, sealed scope)" --> R
    R -- "PUT sealed objects<br/>complete job" --> P
  end
  R -- "outbound: read pages, write scope" --> M
```

- **The platform** keeps one row per link (`edge_links`): the link id, its own signing key and decryption key
  (encrypted at rest), the edge's pinned keys, the cursor of both streams, and counters. It makes no outbound
  connection: it talks only to its own sensors.
- **The relay sensor** is one of the organization's own sensors with a grant that admits `connector_sync` jobs of the
  tool `edge_sync` (profile `collector:edge_sync`). It carries opaque bytes between the mailbox and the platform. It
  holds no link key, never sees the link id (only a hash of it, the mailbox token), and its mailbox location and
  credentials stay on its host: the platform sends only a mailbox **name**.
- **The edge sensor** works on its own, on the last scope document it received, and writes signed, sealed pages.
  It never reads anything from the inside but the scope document.

### Mailbox backends

| Backend | Listening port on the edge host | Listening port inside | Notes |
|---|---|---|---|
| S3-compatible bucket (default) | none | none | the organization's bucket; one credential per side (edge: write pages, read scope; relay: the reverse); write-once names; lifecycle for retention |
| HTTPS outbox inside WireGuard (no bucket) | WireGuard UDP only, silent to unauthenticated packets | none | a separate container with no keys, bound to the WireGuard interface; the relay brings the tunnel up |
| Public HTTPS outbox | TCP 443 | none | pinned mTLS (unknown clients refused at the handshake), request signatures, a mandatory address allow-list, a self-signed pinned certificate. **This opens a port**: the console and the installer say so |
| Hosted mailbox | none | none | planned |
| Directory | none | none | air-gapped sites carry the objects on a disk |

The objects are sealed end to end, so every backend is untrusted: it sees ciphertext and names such as
`l/<token>/r/<20 digits>`.

## 2. Keys and pairing

```mermaid
sequenceDiagram
  participant A as Admin (console)
  participant P as Platform
  participant R as Relay sensor
  participant M as Mailbox
  participant E as Edge host
  A->>P: create link (name, mailbox name, relay, transport) [re-verification when the organization requires it]
  P->>P: link id, signing key, decryption key, 80-bit code
  P-->>A: code + setup commands for both hosts (shown once)
  P->>R: job: write offer at p/HKDF(code)
  R->>M: write offer (AES-GCM under the code, signed)
  A->>E: run the commands (mailbox credentials typed on the host)
  E->>M: read offer, verify, make edge keys (0600)
  E->>M: write hello (sealed to the platform, signed by the edge key)
  E-->>A: prints a 12-digit check
  R->>M: read hello (next job)
  R->>P: upload hello
  P-->>A: "edge wants to pair"
  A->>P: approve with the check typed from the edge host [re-verification when the organization requires it]
  P->>P: pin edge keys, critical audit
  P->>R: job: write scope document #1
  R->>M: write scope #1
  E->>M: read scope #1, start work
```

- Each side makes its own keys; there is no shared secret and no bearer token. The code expires in 30 minutes; an
  unanswered pairing ends as `failed` and its keys are wiped.
- The platform never approves on its own. Approve takes the 12 digits the person read on the edge host; the API does
  not return the digits it expects. A different check is refused (constant-time compare), counted and audited; the
  fifth wrong try ends the pairing and wipes its keys. Parallel tries are counted one by one (versioned update). A
  mailbox or relay that swapped a key changes the check.

### Setup commands

`POST /edge-links` takes `transport` (`bucket`, the default; `tunnel`; `public`; `folder`) and, for `public`,
`allowed_addresses` (1 to 16 public addresses or ranges, never `/0`). The answer holds `commands`, an ordered list of
`{host: relay|edge, title, text}` for that way, and `install_command`, the command that starts the edge. The start
command takes the seccomp profile out of the same image, keeps the container read-only with a temporary `/tmp`, and
passes the pairing code on standard input (`--env-file /dev/stdin`), so it is on no command line or process list.
The code is in the shell history of the edge host and in the container's environment; it works once and expires in 30
minutes. Mailbox credentials are asked for on the host and never pass through the platform.
- The platform's keys are stored with the application key (`APP_ENCRYPTION_KEY`, in the rekey registry), each bound
  to its tenant, row and purpose, so a ciphertext copied to another row does not open.
- Strict sites: `SENSOR_EDGE_PAIR=deny` on the edge accepts only a code typed on the edge host.

## 3. Scope flow

```mermaid
flowchart TB
  S[Organization scope<br/>permanent scope entries, verified domains, exclusions] --> F{Internal?<br/>private, loopback, CGNAT,<br/>.local .internal .lan .corp …,<br/>single-label names}
  F -- yes --> D[Left out, listed in the console<br/>never sent]
  F -- no --> B[syncfeed.BuildScope<br/>canonical, public only]
  B --> V[Scope.Validate<br/>refuses any internal entry]
  V --> X[Seal to the edge key<br/>next scope sequence]
  X --> Q[Held for the relay<br/>one per cycle]
```

- **Roots**: permanent, active scope entries of type domain, subdomain and host, and verified domains.
  **Ranges**: address, CIDR and range entries. **Exclusions**: the organization's scope exclusions.
- **Active**: verified domains, plus permanent domain, address and range entries the organization gave an active tier.
  A host entry stays passive, because the edge applies an active entry to the names under it. Everything else is
  passive only.
- **Pace**: passive every 6 hours, active every 24 hours, at most 50 requests a second. **Expiry**: 30 days; after
  it the edge stops active checks.
- A new document is sealed when the content changes, when the pages it acknowledges move, when a resync is asked or
  withdrawn, or when the delivered one is a week old; never more than one waits for the relay.
- The console lists what was left out and why ("left out because internal").

## 4. Ingest rules: evidence, never authority

Every report in a page goes through the strict CTIS decoder and the normal ingest, under the binding `edge`:

| Rule | How |
|---|---|
| Tenant | from the link row only |
| Channel | `integration`, set by the platform whatever the page says |
| Tool | `edge:<source adapter id>`; the `edge:` names are reserved: a sensor report that uses one is refused |
| Sender | the link (`edge-link:<link row id>`): the edge's source records never mix with a scanner's or another link's |
| Internal data | assets with an internal address or name, and the findings on them, are dropped and counted |
| Existing assets | never changed by the edge (it may create new ones) |
| Ownership | new attribution rule `edge_reported` (0.60, medium): a name the edge reported is a candidate unless the organization's own scope join or a verified domain confirms it |
| Scans | the edge never authorizes one: the active gate is unchanged |
| One finding | the fingerprint ignores the tool, so the same exposure seen inside and outside is one finding with two source records |
| Scan identity | an edge sighting never moves a finding's `scan_id`, `sensor_id` or last-seen tool |
| People | a finding a person resolved or marked is never reopened or changed by the edge |
| Closure | never: no source-resolve for edge tools, partial coverage, no auto-resolve |
| Gone | marks only the link's own source record stale (`stale_at`, reason `not_seen` or `out_of_scope`); a new sighting clears it |
| Snapshot | when the last part of a snapshot arrives, the link's records the snapshot did not touch go stale (`not_seen`) |

## 5. Source adapters

The platform never knows the source. It reads `sync-feed/v1` pages of CTIS records; the adapter id is a label
(`edge:<id>`). The edge side (sdk-go `pkg/edgesync`, planned) gives adapters a `Source` interface: a manifest (id,
name, version, record kinds, capabilities, config schema, rate limit, label) and a pull with a cursor that returns
CTIS reports, "gone" entries and snapshot marks. A page writer turns them into signed, sealed pages and enforces the
scope on every record, so an adapter cannot leak or widen. A conformance kit checks an adapter: valid CTIS, stable
identities across pulls, tombstones, cursor resume, page bounds, no private addresses, scope respected. Another
product plugs in as an adapter on the edge host (or on the relay host when it is a hosted API), with no platform code.

## 6. Threats and controls

| Threat | Control |
|---|---|
| Inbound to the inside | nothing listens inside; the relay dials out in a signed job; the platform talks only to its sensors |
| Internal data leaves | only the scope document leaves; internal entries are left out by the platform and refused by the contract; jobs carry the mailbox token and names, never the link id or a credential |
| Mailbox, outbox host or relay reads data | HPKE to the reader's key; names carry no host names |
| Forged objects | Ed25519 by the edge key pinned at approval, checked by the platform |
| Replay, rollback, reorder, rename | sequence and link bound in the signature and the HPKE info; hash chain; next-only cursor; the upload window refuses a page at or before the cursor |
| Pairing interception | offer sealed under the code; check typed by a person, never shown by the platform, five tries; step-up approve |
| Another organization | tenant from the session or the sensor key; the relay must be the organization's own sensor; uploads only for the sensor's own open job; every query tenant-scoped |
| Edge widens scope, authorizes scans or closes findings | evidence rules above |
| Compromised edge | holds only the public scope and its results; it can lie (evidence) or stop (lag); revoke ends it |
| Compromised relay | can withhold or delay (lag, gap); cannot read or forge |
| Key disclosure | keys encrypted at rest, bound to their row; never in a response or a log; wiped on revoke or failed pairing |
| Alert flooding | a refused object is audited and alerted once per change of error class |

## 7. Failure modes and recovery

| Failure | What happens | Recovery |
|---|---|---|
| Relay offline or job fails | the link records `relay_unavailable` or `command_failed`; the next cycle retries | fix the relay; nothing is lost (the mailbox keeps pages) |
| Page refused (signature, chain, open) | the cycle stops at that page; critical audit and an organization alert | check the edge host and the mailbox; revoke if the edge may be compromised |
| Gap (pages expired before the relay read them) | resync is set; the next scope document asks the edge for a snapshot | automatic; records the snapshot does not report go stale |
| Store error during ingest | the page is not applied and runs again next cycle | automatic (re-applying is idempotent) |
| Pairing not answered in 30 minutes | `failed`, keys wiped | create a new link |
| Revoked scope not delivered | three jobs try; then the platform stops anyway and wipes its keys | stop the edge on its host |

## 8. Operations

- **Status** (`GET /api/v1/integrations/edge-links`): status, last pull, the page cursor and how far behind the
  edge's index it is, the scope document in force and what it left out, error class, pages and reports applied,
  records dropped by reason.
- **Lag**: `behind` (pages the edge wrote that are not applied) and `last_pull_at`. A link whose scope document is a
  week old gets a new one.
- **Revocation**: `POST /api/v1/integrations/edge-links/{id}/revoke` (re-verification when the organization requires it). An approved edge receives a revoked
  scope document and deletes its keys and results; the platform stops pulling and wipes its keys. Data already
  ingested stays.
- **Rotation** of the platform's link keys is planned; until then, revoke and pair again.
- **Limits**: 5 live links per organization, 5 new links an hour, 32 pages and 128 MiB per job, 8 MiB per object.

## 9. API

| Method | Path | Gate |
|---|---|---|
| GET | `/api/v1/integrations/edge-links` | `integrations:read` |
| GET | `/api/v1/integrations/edge-links/{id}` | `integrations:read` |
| GET | `/api/v1/integrations/edge-links/relays` | `integrations:manage` |
| POST | `/api/v1/integrations/edge-links` | `integrations:manage` + re-verification when the organization requires it |
| POST | `/api/v1/integrations/edge-links/{id}/approve` | `integrations:manage` + re-verification when the organization requires it |
| POST | `/api/v1/integrations/edge-links/{id}/revoke` | `integrations:manage` + re-verification when the organization requires it |
| PUT | `/api/v2/sensor/commands/{command_id}/sync-objects/{kind}/{seq}` | signed sensor request; the sensor's own open `edge_sync` job |

Session only: organization API keys are refused on the console routes.

## Key files

- `server/internal/app/edgesync/`: the service (links, pairing, setup commands, relay list, scope, jobs, processing,
  uploads).
- `server/pkg/domain/edgelink/`: the link and its repository.
- `server/internal/infra/postgres/edge_link_repository.go`, `edge_source_records.go`: storage and stale marks.
- `server/internal/app/ingest/binding.go`, `channel.go`, `receipt.go`: the `edge` binding.
- `server/internal/infra/http/handler/edge_link_handler.go`, `edge_sync_upload_handler.go`: the API.
- `server/internal/infra/controller/edge_sync.go`: the controller.
- `server/migrations/20261205040207_edge_links.up.sql`, `20261205040208_edge_links_validate.up.sql`,
  `20270101071758_edge_link_pairing_limits.up.sql`.

Related: [sensors](sensors.md), [sensor relay](sensor-relay.md), [feed transfer](feed-transfer.md),
[EASM](easm.md), [outbound requests](outbound-requests.md), [result binding](sensor-result-binding.md).
