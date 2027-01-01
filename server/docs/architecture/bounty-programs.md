# Bug-bounty programs

Design: [RFC-065](../rfcs/RFC-065-bug-bounty-programs.md). Scope model:
[RFC-054](../rfcs/RFC-054-scope-model.md), [active-probe-gate.md](active-probe-gate.md).

A **program** is a bug-bounty or disclosure program a person in the
organization tests under its published rules. It owns scope entries
(`authorization_source = program`), exclusions for the items it lists as out
of scope, its rules and a group whose members work on it.

## Flow: import a program

Checked against the code of v0.19.1 and develop on 2026-11-05 (no change
between them in this area). A followed public program (`POST
/programs/subscriptions`) and a sync take the same path from step 5, with
entries inactive until a member accepts the terms hash.

```mermaid
sequenceDiagram
  autonumber
  actor R as Researcher or admin
  participant H as BountyProgramHandler
  participant S as bountyprogram.Service
  participant L as Job signer scope ledger
  participant DB as bounty_programs, scope_targets, exclusions
  participant T as programtarget.Ingester
  participant I as ingest.Service.Ingest
  R->>H: POST /api/v1/programs/preview (attack_surface:programs:write)
  H->>S: Preview: ParseScope, RFC-054 guardrails, terms_sha256
  H-->>R: items in, out, not scannable, terms hash
  R->>H: POST /api/v1/programs {accept_terms_sha256} (re-verification when the organization requires it)
  H->>S: Import(tenant from token, actor)
  S->>S: Preview again, checkTerms(accepted == computed)
  S->>L: CommitEntries(program entries, policy program_attestation)
  L->>DB: repo.Import: program, group with the importer, entries, exclusions
  S->>S: recordAttestation (terms hash per person)
  S->>T: assign: IngestProgramTargets (at most 4x MaxScopeItems)
  T->>I: CTIS report, BindingTrusted, SourceKind import or feed,<br/>partial, NoExposureProjection
  T->>DB: ReplaceTargetAssets, AssignProgramAssets (asset_owners, data scope)
  S->>S: NotifyAdmins, scope join scheduled
```

At scan time the one authority check (`scopeauth`) treats program entries
like any entry; `internal/app/scan/active_proof.go` refuses platform sensors
for program-only targets, and command delivery attaches the program rules
(below).

## Where a program target is decided

```
paste / CSV ──► bountyprogram.ParseScope ──► items (in / out / not scannable)
                                   │
        public internet only (bp.PublicTarget: no private, CGNAT, loopback,
        link-local, ULA or reserved range, no internal-only name)
                    RFC-054 guardrails (PSL, deny list, CIDR caps)
                                   │
       preview ──► terms_sha256 ◄── import / re-import / reactivate (step-up + attestation)
                                   │
          scope_targets (program)  +  bounty_program_exclusions  +  bounty_programs
                                   │
   scan trigger ──► one authority check (scopeauth, unchanged) ──► platform sensors?
                                                                   └─ never for program-only targets
                                   │
              scan_run_scope_snapshots ──► scope_snapshots (sha256, body)
              scan_run_scope_decisions: why each target was or was not scanned
```

A run also keeps, per decision and rule, its targets with the true counts and a
bounded list of names, read through
`GET /api/v1/scan-runs/{id}/scope-decisions` in the caller's data scope
([spec](../specs/why-a-scan-was-allowed.md)).

## Rules of the model

- **A program covers the public internet only.** Its entries take effect on
  the importer's attestation alone, so an entry may not reach the
  organization's own network: `bountyprogram.PublicTarget` refuses every
  in-scope item that is, or overlaps, a private (RFC 1918), carrier-grade NAT
  (`100.64.0.0/10`), loopback, link-local, unique-local (`fc00::/7`),
  multicast or reserved block, and internal-only names (`localhost`,
  `.local`, `.internal`, `.lan`, `.corp`, `.home.arpa`, single labels). The
  check runs in the shared preview (`previewItems`), so every path sees it:
  preview, import, re-import, accepting synced terms and confirming feed
  suggestions answer 400 `PROGRAM_TARGET_NOT_PUBLIC` naming the items and
  create nothing; a program feed change marks such an entry `refused` and
  does not create it. Program exclusions are not checked (they only take
  targets out).

- **The authority check does not change.** A program entry is an ordinary
  entry: it covers a target while it is active. Suspend and end deactivate the
  program's entries; re-import deletes the entries of items no longer listed.
- **No second approver for program entries.** The importer's attestation of
  the program's terms (program URL, rules, in and out of scope, hashed)
  replaces it. A changed paste or changed rules need a new attestation; the
  server refuses a hash that does not match what it computes.
- **An entry over the organization's own scope waits** when the data scope of
  the person who puts it into effect is limited: somebody with access to all
  assets approves it. The other entries of the program take effect (`own_scope.go`;
  RFC-065 section 5.4, "Own scope").
- **Ownership scope is untouched by programs.** The program routes create
  only program entries; the general scope routes refuse to create one and
  refuse widening one.
- **Own sensors only.** The trigger never routes a target that only program
  entries cover to platform sensors, whether the platform sensor proof setting is on or off.
- **Tier.** Program entries allow at most T1, T0 when the program forbids
  automated scanning.
- **Program exclusions bind program entries only.** An out-of-scope item (and
  the unlisted apex of a program wildcard) is a program exclusion: no
  `program` entry of the organization covers that name, for any program or
  researcher. The organization's own entries (ownership, self-attestation,
  letters) and the RFC-054 exclusions are untouched; the program detail shows
  where a program exclusion overlaps the organization's own scope.

## Researcher role and data scope

- Permissions `attack_surface:programs:read|write`; a role created from the
  `researcher` template (RFC-095; the built-in Researcher role until then)
  holds them with scans, findings and read-only assets and sensors. Owners and administrators hold every program permission.
- Every program has a group (type `project`). The program assignment pass
  keeps `asset_owners` rows with `assignment_source = 'program'` for the
  assets the program's active entries cover; the `asset_owners` trigger keeps
  `user_accessible_assets` current. A member of the group sees those assets
  and their findings and nothing else of the organization (Layer 2, RFC-050).
- Program lists and details show a restricted caller only their programs; a
  program they may not see answers 404.
- Act scope: a restricted member may scan a typed target an active entry of
  one of their programs covers.

## Rules at delivery

A program's rules travel with every job a sensor gets (RFC-065 §12). Command
delivery (`command.Service` Poll, claim-N, claim by id) asks
`bountyprogram.Service.JobRules` for the programs whose in-effect entries
cover the job's targets (program exclusions applied, the command's own
tenant only):

- outside a covering program's testing windows the job waits: the scan
  window hold evaluates them as allow windows that cannot be overridden
  (RFC-067, [scan-windows.md](scan-windows.md));
- two programs with different values for one header, or different
  User-Agent settings (a single value or a rotation list, compared whole):
  the job fails with `PROGRAM_RULES_CONFLICT`;
- otherwise the delivered copy carries the headers and User-Agent in
  `http_policy` and a `rate_limit` capped at the smallest program rate; the
  stored command is unchanged;
- headers or a User-Agent go only to a sensor that reports the capability
  `http.identity@1` (its tools send them on every request; others would
  ignore them); a failed lookup withholds the job;
- a program's `identification_required` (new programs default to on in the
  console) makes the job require identification: without a header or query
  parameter from any layer it fails with `IDENTIFICATION_REQUIRED_MISSING`,
  and only a sensor that reports `http.identity.required@1` gets it
  ([scan-identification.md](scan-identification.md)).

The trigger refuses conflicting rules up front (`PROGRAM_RULES_CONFLICT`);
a run outside a testing window waits, a scheduled one is deferred to the
next opening, and a target whose windows never open refuses the run
(`SCAN_WINDOW_NEVER_OPENS`). Programs cannot require credential or connection
headers.

## Letters of authorization

A signed letter (`/api/v1/scope/letters`, RFC-065 §13) is stored as an
attachment with its SHA-256 and a validity of at most two years. It
authorizes nothing by itself: a scope entry with authorization source
`authorization_letter` names it, goes through the approval policy, and is in
effect only while the letter is valid (the in-effect read joins the letter).
Revoking a letter (scope approvers) or its expiry stops every entry naming it
at once. A letter's attachment cannot be deleted while the letter exists.
The job signer's scope ledger follows (RFC-040 §11.5): a revocation removes
the letter's entries, and a letter entry's ledger expiry is never later than
the letter's end.

## Scope sync

A program's scope can come from the researcher API of the platform that runs
it (`program_api`: handle, username and an API token stored encrypted and
never returned) or from a scope file the program publishes on its own
registrable domain (`program_file`), read with the SSRF-safe HTTP client
on public addresses only (`httpsec.RequestPolicyHTTPClient`, never marked
for the installation's private ranges: a range an operator opened for the
installation's integrations does not apply to a URL an organization typed)
(RFC-065 §14). A failed read is stored and returned in fixed words. A sync, on demand or by the controller, applies narrowing at
once (removed entries, new program exclusions; a closed program is suspended)
and keeps widening as pending terms: nothing new authorizes until a member
accepts the pending terms hash (`/pending/apply`, re-verification when the organization requires it, audited). Every
sync write goes through the job signer's ledger hook (`CommitEntries`).

## Private programs

A program is `private` (default for new programs) or `public` (RFC-065 §15).
`/programs/new` starts from a source: entered by hand or imported from a file
(the platform's CSV export, a Burp Suite target scope, any CSV with a column
mapping); no link or credential is needed. A Burp host expression becomes an
entry only when it names exactly one host or one name's subdomains.

```
caller ──► canSee (access.go)
             public : full-data caller or program member
             private: owner or program member          (else 404, like another tenant)
        ──► attested? (bounty_program_attestations.terms_sha256 == program.terms_sha256)
             no : locked view (name, platform, terms text) ; details 409 PROGRAM_ATTESTATION_REQUIRED
             yes: details ; every view of a private program audited (bounty_program.viewed)
scope views (GET /scope/targets[/{id}]) leave out private program entries the caller may not see
```

A change of terms locks the program again for everyone until they accept the
new hash (`POST /programs/{id}/attest`).

## Public program monitor

Public programs come from a signed feed (`openctemio/programfeed`, built like
the vulnerability feed of RFC-066 §5.5). The platform never calls the
bug-bounty platforms.

```
PROGRAMFEED_DIR ──► programfeed.VerifyDir (pinned root, key-set version ≥ last,
                     sequence > applied, not expired, size + SHA-256 per file)
                 ──► ReadPrograms (RecordParser v1, every record validated)
                 ──► public_programs + program_feed_state (one transaction)
                 ──► reconcile: subscribed programs whose terms differ
                        narrowing only  → applied at once, still in effect
                        widening / rules / terms / pending → entries inactive,
                                          pending_attestation, admins notified
                        closed / removed → suspended
POST /programs/subscriptions ──► tenant program (public_feed), entries inactive
POST /programs/{id}/reactivate (re-verification when the organization requires it, terms hash) ──► entries in effect (CommitEntries)
```

Before acceptance only passive work runs: the active-probe gate finds no
active entry.

Program assets: `asset_program_links` records which program lists or covers
an asset; `assets.system_tags` and `assets.program_only` are derived from it
by the assignment pass (`program_asset_links.go`) and never written by a
request. Dashboards and program metrics leave program-only assets out by
default; the inventory filters on `program_assets`.

A second stream reads the operator's own unsigned local bundle
(`PROGRAMFEED_LOCAL_BUNDLE_DIR`, `programfeed.VerifyLocalDir`) only while a
platform administrator has it enabled (admin console, step-up, audited).
Its programs are local-only: every target is a suggestion until confirmed;
the signed stream's record wins on the same id. Program assets will carry provenance and system tags and be
left out of the organization's own metrics by default (RFC-065 §16.5).

## Typed targets and per-target qualifiers

The classifier keeps what a program lists: `api.x.com:8443/tcp`,
`198.51.100.5:22` and `https://api.x.com:8443` become entries of the host
limited to that port (never the whole host); a URL with a path becomes a
path-limited URL entry; feed targets carry `ports`, `protocol` and
`path_prefix` (schema 1.1) into the same limits, and a limit an entry cannot
carry leaves the target not scannable. An out-of-scope service excludes its
whole host when an in-scope item reaches its port, and is only listed when
the host is in scope on other ports alone. The limit is part of the terms
hash and of a sync diff (relaxing it is a widening).

Each item also keeps what the program says about it, stored with the
program's items and shown on the program page, never used to authorize:
bounty eligibility, maximum severity, environment, testing instructions
(1 000 characters), prerequisites (500) and trust (`published`,
`published_by_platform`, `inferred`). Enforcement of the limits:
[active-probe-gate.md](active-probe-gate.md#port--and-path-limited-entries-rfc-065-168).

The program page shows one part at a time, in tabs with the targets first:
**Targets** (these items), **Scope entries**, **Exclusions**, **Rules and
source** (the accepted terms, the rules and where the scope is read from)
and, for a private program, **Notifications**. What needs a decision
(accepting the terms, pending scope changes, suggestions, the re-import
form) stays above the tabs.

## Program targets as assets

Each time a program's scope is applied (import, re-import, follow, feed
reconcile, sync, pause, end), `bountyprogram.Service.assign` first hands its
items to `programtarget.Ingester`, which builds one CTIS report and sends it
through the standard ingest for the program's tenant:

| Item | Asset |
|---|---|
| name, `*.name` | `domain` (a wildcard: its base name) |
| address, CIDR or range | `ip_address`, `network` |
| `host:port[/proto]` | the host asset and a `service` asset per listed port |
| URL with a path (`api` when the program says so) | `web_application` / `api` |
| mobile app, source repository | `mobile_app`, `repository` (no entry: never scanned) |
| executable, hardware, smart contract, AI model, other | none (a program target only) |

The ingest is a trusted binding with source kind `feed` (followed public
programs) or `import` (files and pastes), so dedup, attribute
reconciliation (the program states its network targets as public) and the
change timeline apply unchanged, and an identical re-import is a replay
(no event). The report opens no exposure (`NoExposureProjection`) and,
coming from no port scanner, closes no port; the organization's scope
exclusions still drop matching new assets. The asset ids it names are
recorded in `bounty_program_target_assets` (tenant-composite keys, cascade
with the program and the asset, moved by an asset merge), and the program
assignment pass counts them as the program's targets next to what its
entries cover, so a mobile app is a program asset (link, system tags,
program-only, the program group's data scope) without any entry. An ended
program keeps no targets; the assets stay the tenant's.

### Chunked bundles (format v2)

When the source offers bundle format v2 (a `latest.v2.dsse.json` pointer in
`PROGRAMFEED_DIR`, or `PROGRAMFEED_URL` / `PROGRAMFEED_MIRRORS` configured),
the importer reads it through the sdk-go bundle consumer
(`feed-transfer.md`, the chunked feed transfer design); otherwise the whole-bundle (v1)
reader above runs, for one release.

```
origins: PROGRAMFEED_URL → PROGRAMFEED_MIRRORS → PROGRAMFEED_DIR
  (SSRF-guarded client, retries + Retry-After, Range resume, circuit breaker,
   verified chunk cache in FEED_CACHE_DIR)
──► key set: feedsign.VerifyKeySet (pinned root, version ≥ last accepted)
──► pointer + manifest: signature, pin, feed, sequence > applied (else
    ErrRollback), delta only on its base, expiry ≤ 7 days, caps
──► per chunk (sha256 before parse): programs then changes, every record
    validated, ids ascending inside ordered chunk ranges; one transaction:
    upserts (never over a newer sequence of the same stream, never over a
    live signed record from the local stream) + feed_checkpoints advance
──► complete: snapshot archives the stream's older rows; program_feed_state
    and feed_checkpoints record the applied sequence (one transaction)
```

`feed_checkpoints` (one row per feed: `programfeed`, `programfeed-local`,
`vulnfeed`) holds the applied sequence and the bundle in progress with its
next chunk; a crash resumes at that chunk, a refused chunk leaves everything
after it unapplied, and the row never moves back. It is platform-wide by
design (no tenant column, no tenant data); tenant effects run afterwards in
the tenant-scoped reconcile. A manifest whose `meta.collector.local_only` is
set is refused on the signed stream. The local stream reads the unsigned
`snapshot.v2.manifest.json` (and delta) of `programfeed build --local-only`
only while the source is enabled: the importer checks the manifests, signs
them with a key that exists only for that run in a private directory, and
the same consumer applies them with the same chunk checks and checkpoint.

## Confidentiality of private program assets

Program-only assets of private programs, and their findings, are visible to
the programs' members and the organization's owners only: the data-scope
layer leaves them out for everyone else, administrators included (404 by
id, absent from lists, exports, counts and dashboards). Shared assets stay
visible without the private program's tags, and the inventory's tag
filter matches only the tags of programs the viewer may see. Details:
[authorization-matrix.md](authorization-matrix.md#data-scope-layer-2-access-groups).

## Outbound delivery of private program events

Integrations and automations are organization-wide, so an event about an
asset only private programs list (program-only, no public program, not
opted in) leaves the platform only through the integrations a member
attached to one of those programs. One resolver
(`internal/infra/postgres/program_delivery.go`, `bountyprogram.Delivery`)
decides for every path:

| Path | Rule |
|---|---|
| Notification outbox (Slack, Teams, Telegram, email, webhook, Splunk HEC) | restricted entry sent only to program channels; private program names scrubbed for every other destination; resolver error = retry, no send |
| Automations | restricted findings and assets start no automation |
| EASM alerts | restricted exposures skip the organization digest and go out on their own (then routed by the outbox) |
| Outbox view (`GET /notification-outbox`, `/{id}`) | integration admins who are neither an owner nor a member read private program names, handles and tags scrubbed in title, body, last error and metadata; resolver error = 500 |

An owner may let a private program's events reach every organization
channel (`PUT /programs/{id}/org-channels`, reason, re-verification when the organization requires it, audited);
program names stay scrubbed there. Members attach channels with
`PUT /programs/{id}/notification-channels/{integration_id}` (`integrations:manage`,
step-up, audited). Details: RFC-065 §15.4.

## Evidence

Every scan run links to a scope snapshot: the entry that covered each of its
targets (with source, program and tier), those programs with their
attestation and program exclusions, and the count of uncovered targets.
Identical authority gives the same hash and one stored body.
`GET /api/v1/scan-runs/{id}/scope-snapshot` returns it to callers who may see
the run and hold `scope:read` or `programs:read`.

## Files

| Path | What |
|---|---|
| `pkg/domain/bountyprogram/` | program entity, rules, scope parser, terms hash |
| `internal/app/bountyprogram/` | import, re-import, lifecycle, attestation, assignment pass, delivery settings (`delivery.go`) |
| `pkg/domain/bountyprogram/delivery.go`, `internal/infra/postgres/program_delivery.go` | outbound delivery decision, program channels, organization-channel opt-in |
| `internal/app/scopeauth/` | program exclusions bind program entries; `ProgramOnly`, `CoveredByPrograms` |
| `internal/app/scan/active_proof.go` | platform-sensor refusal for program-only targets |
| `internal/app/scan/scope_snapshot.go`, `internal/app/scope/snapshot.go` | snapshot per run |
| `internal/infra/postgres/bounty_program_assign.go` | program assignment pass (data scope) |
| `migrations/001495_bounty_programs.*` | tables, columns, permissions, Researcher role |
| `pkg/domain/bountyprogram/windows.go`, `internal/app/bountyprogram/rules.go` | testing window validation, the rules a job carries (windows are evaluated by `internal/app/scanwindow`) |
| `internal/app/command/program_rules.go`, `internal/app/scan/program_rules.go` | rules at delivery and at trigger |
| `pkg/domain/scope/letter.go`, `internal/app/scope/letters.go` | letters of authorization |
| `pkg/domain/bountyprogram/sync.go`, `internal/app/bountyprogram/sync.go`, `internal/infra/bountysource/` | scope sync |
| `migrations/001549_authorization_letters.*`, `migrations/001610_bounty_program_sync.*` | letters, sync state |
| `pkg/domain/bountyprogram/scope_file.go` | scope files: platform CSV, Burp scope JSON, CSV with a column mapping |
| `internal/app/bountyprogram/access.go` | visibility, per-person attestation, hidden program entries |
| `migrations/001700_private_programs.*` | visibility, terms text, optional link, attestations |
| `internal/infra/postgres/program_asset_links.go`, `migrations/001792_program_assets.*` | program asset links, system tags, program-only |
| `pkg/feedsign/` | shared verification of signed feed bundles (DSSE, root, key set) |
| `pkg/programfeed/` | program feed bundle: verify, read records (`V1` parser) |
| `internal/app/programfeed/`, `internal/infra/controller/program_feed.go` | importer and reconcile |
| `internal/app/bountyprogram/subscription.go`, `internal/infra/postgres/public_program_repository.go` | subscriptions, catalog |
| `migrations/001736_public_program_feed.*` | catalog, feed state, subscriptions |
