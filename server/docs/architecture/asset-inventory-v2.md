# Asset inventory v2

This page is the working reference for how the inventory is modelled,
queried, grouped, excluded and automated. The decisions and their reasons
are in [RFC-042](../rfcs/RFC-042-asset-inventory-v2.md).

- **Status: planned.** RFC-042 was accepted on 2026-10-03, with owner
  decisions D1–D21 as recommended. Nothing on this page is built yet
  unless a section says so. P0 ships as the seven slices in RFC-042 §9.1.
- Update each section from "planned" to "shipped" in the PR that lands
  it.

## The model in five lines

1. An **asset** has identity ([RFC-028](../rfcs/RFC-028-asset-identity-model.md)),
   owner, criticality, attribution ([RFC-036](../rfcs/RFC-036-easm.md)) and
   labels.
2. A **service** is one `host:port/transport` row in `asset_services`.
   Its HTTP, TLS, network, technology, label and screenshot columns are
   typed. People browse services.
3. An **observation** is a facet value seen over a time span. A row is
   written only when the value changes (`inventory_observations`).
4. **OQL** is the single query language for lists, facets, group-by,
   saved filters, dynamic groups, policies, exports and scan selections.
5. The **target gate** (`scope.Gate`) decides whether anything may be
   probed. Every dispatch path calls it.

## Classes, the type registry and lenses

OpenCTEM has 37 asset types. Each type belongs to exactly one fixed
**class**, an abstract kind above the type. Each class belongs to
exactly one **lens**, which is a UI tab. The source-native type
(`aws_instance`, `github_repo`) stays on the source record for
provenance.

| Lens | Classes (types) |
|---|---|
| External surface | `domain` (domain, subdomain), `ip_address`, `certificate`, `service` (service rows, generic service), `web_endpoint` (discovered_url) |
| Applications | `application` (application, website, web_application, api, mobile_app) |
| Cloud & infrastructure | `host` (host, compute, endpoint), `function` (serverless), `cloud_account` |
| Containers & Kubernetes | `container`, `cluster` (kubernetes*), `artifact_registry` (container_registry) |
| Code | `code_repo` (repository) |
| Identities | `identity` (identity, iam_user, iam_role, service_account) |
| Data | `data_store` (database, data_store, storage, s3_bucket) |
| Network | `network` (network, vpc, subnet, firewall, load_balancer) |
| (All assets only) | `other` (unclassified) |

OQL has `lens:`, `class:` and `type:` core fields.

**Stored types vs input names** ([RFC-042 §6.3.8](../rfcs/RFC-042-asset-inventory-v2.md#638-type-model-hardening-amendment-2026-10-03)).
Of the 38 names in the table, 17 are **core types** and are the only
values `assets.asset_type` may hold. The other 21 (`website`, `api`,
`compute`, `iam_user`, `s3_bucket`, `firewall` …) are **aliases**: input
names that every write path (REST, CSV and bulk import, importers,
ingest, connectors, seeds) resolves to (core type, sub_type). Feature
code keys on the class or on (type, sub_type), never on an alias.

- A **sub-type is a kind**, from a closed list per core type. A vendor is
  the `provider`, an engine or OS is an attribute. Legacy sub-type values
  are mapped on input (`postgresql` → `relational` + `engine`).
- REST and import reject an unknown sub-type; ingest keeps it in
  `properties.x_native_sub_type` and stores no sub-type.
- Behaviour is declared in the registry: `scannable_by` (the tool target
  types that can scan the type), `exposure_default`, and the relationship
  constraints resolved to (core type, sub_type).
- Type-aware features read the registry on the stored pair, never a type
  name: exposure inference (`exposure_default`), asset-group counters (by
  class), scan coverage, threat-model applicability (keyed by
  `(asset_type, sub_type)`, migration 000457), relationship constraints
  (enforced on human writes, after the tenant and data-scope checks),
  scanner compatibility (`scannable_by`), assignment-rule type conditions,
  and the web scope, relationship and create-finding matchers. A row still
  stored under an alias name reads as its alias's pair until the data
  normalisation (T3).
- Scanner compatibility is **enforcing** (O6): a scanner is handed only
  the asset-group members whose stored (type, sub_type) its target types
  can scan, at run dispatch and again at every workflow step's command
  (`internal/app/scan/type_gate.go`). A run or step with nothing left is
  refused (`NO_COMPATIBLE_TARGETS` / `INCOMPATIBLE_TARGETS`); assets whose
  compatibility cannot be decided are dispatched.
- An endpoint is a host (migration 000773): `endpoint` is an input alias
  of `(host, workstation)`, so a laptop seen by a network scan and by EDR
  is one host family for identity matching; 16 core types.
- One web sub-type (O3, migration 000685): a web application is stored as
  `(application, website)` and labelled "Web application";
  `web_application` is an input name only (`type_inputs`).
- Stored data is normalised (T3, migration 000684): every row holds a core
  type and a declared sub-type, enforced by `chk_assets_core_type`. Each
  move is ledgered and reversible, recorded as a `reclassified` history
  entry, and look-alike applications are queued for dedup review, never
  merged. Deploy it with an explicit migrate step (`air` does not migrate).
- Status: rules accepted 2026-10-03; implementation in the T1–T3 PRs of
  §6.3.8. This page moves the bullets to "shipped" as they land.

**The registry.** `server/configs/asset-types.yaml` is the single
definition. `make generate-asset-types` emits Go and TypeScript, and
`GET /api/v1/asset-types` serves the same data to the web. Per type it
declares:

- the class;
- the attribute schema;
- facets and group-by fields;
- the row and card renderer names;
- the detail sections;
- allowed relationships;
- identity keys in match order;
- the scanners that accept the type.

**Storage.** Per-type attributes live in `properties` JSONB, validated
against the schema. Every facet attribute gets a generated partial
expression index, and a `jsonb_path_ops` GIN index serves containment
queries. Core facets are real columns. Extension tables are used only for one-to-many data
(`asset_services`, `asset_components`, `asset_repositories`).

**Retired.** These are replaced by the registry or generated from it:

- `category.go`;
- `asset_type_categories`;
- `category-templates.tsx`;
- the per-type `config.tsx` pages.

**Lenses.** A lens is a registry preset: its classes or base query, its
row or card, and its default facets and group-by. The lenses are:

- All assets (core columns + a type-aware cell);
- External surface (rich service rows);
- Applications;
- Cloud & infrastructure;
- Containers & Kubernetes;
- Code;
- Identities;
- Data;
- Network.

The old `/assets/<type>` pages redirect to lens presets.

**The unified core** applies to every type: name, type, class, owner,
criticality and effective criticality, attribution state and confidence,
exposure, labels, first and last seen, sources, open findings and groups.

**Attack surface to code.**
`GET /api/v1/assets/{asset_id}/paths?to_class=code_repo` walks
traversable relationship types, for example

> domain → subdomain → IP → service → application → load balancer →
> workload → container ← repository (`deployed_to`)

with data scope applied at every hop.

## The property schema

An asset's free-form `properties` follow one schema per type
([RFC-042 §6.3.9](../rfcs/RFC-042-asset-inventory-v2.md#639-the-property-schema-amendment-2026-10-07)),
declared in `server/configs/asset-types.yaml`:

- `properties`: every key once, with `label`, `label_vi`, `format` (`ip`,
  `url`, `code`, `expiry`), `synonyms` and, when restricted, `classes`;
  `expiry` marks the timestamp after which an asset is no longer valid
  (`not_after`, `expires_at`; a time attribute only): the web shows it
  against today and the list filters it with `expires_before` /
  `expires_after` (the inventory's "Expired" and "Expiring in 30 days"
  views), a malformed value never matching;
- each type's `attributes`, plus `common_properties` for every type.

| Concept | Canonical key | Folded synonyms |
|---|---|---|
| The asset's addresses | `ip_addresses` (list) | `ip`, `ips`, `ip_address` (string), `resolved_ip`, `resolved_ips`, `addresses` |
| Name servers | `nameservers` | `nameserver` |
| Technologies | `technologies` | `technology` |
| Certificate SANs | `sans` | `san` |

Writers fold synonyms with `asset.NormalizeProperties` (ingest, REST,
import). Readers use `asset.IPAddresses` / `asset.PropertyStrings`, which
also read a synonym an older row still holds; SQL builds its predicate from
`asset.AddressPropertyKeys`. A key restricted to classes (`port`, HTTP
status, banner, ...) is never stored on another class: ingest routes a port
on a domain, host or address to that asset's `host:port/proto` open-port
service (`exposes`), REST and import refuse it. A domain's addresses are
also `resolves_to` edges to IP assets (first seen `created_at`, last seen
`last_verified`).

The web Properties section renders from the generated schema: labels in
the viewer's language, addresses linked to their IP assets, unknown keys
under "Other".

### Property names

Every property key is named by these rules
([RFC-042 §6.3.10](../rfcs/RFC-042-asset-inventory-v2.md#6310-property-names-amendment-2026-10-08)).
The generator (`cmd/gen-asset-types`) refuses a registry that breaks the
mechanical ones.

1. **The registry is the only source.** A key exists because
   `asset-types.yaml` declares it. The web names a key through the generated
   `AssetPropertyKey` type (`propertyValue`, `propertyStrings`, the facts
   helpers): a key outside the registry does not compile, and
   `property-key-guard.test.ts` fails on any `asset.metadata.<key>` read in
   asset code. A new key is one YAML line plus `make generate-asset-types`;
   its labels, format and facet/group flags live on that line.
2. **English `snake_case`, flat.** Keys sit directly in `properties`, never
   nested or dotted, so JSONB predicates, facets and group-by stay one
   lookup. Enum values are lowercase.
3. **Meaning follows open schemas, flattened.** Where OCSF, ECS or
   OpenTelemetry has the field, the key takes its meaning and its name with
   the dots folded (`os.name` → `os_name`, `host.architecture` →
   `architecture`, `cpu.count` → `cpu_count`). A field from a protocol spec
   keeps the spec's term (X.509 `not_before`, `not_after`, `sans`; DNS
   record names).
4. **No type prefix.** The type is the namespace: a certificate's issuer is
   `issuer_cn`, not `cert_issuer`; a host's OS is `os_name`, not `host_os`.
5. **Suffixes say what the value is.**
   | Kind | Rule | Examples |
   |---|---|---|
   | boolean | `is_<state>` or `has_<thing>` (enforced) | `is_virtual`, `is_public`, `has_mfa`, `has_tls` |
   | timestamp | `<event>_at`, RFC 3339 UTC (enforced; spec terms excepted) | `expires_at`, `last_login_at` |
   | count | `<thing>_count` | `cpu_count`, `node_count` |
   | identifier | `<thing>_id` | `account_id`, `vpc_id` |
   | quantity | the unit in the name; new keys use `_bytes` / `_seconds` | `memory_gb`, `timeout_seconds` |
   | list | plural, always an array, even with one value (enforced) | `ip_addresses`, `technologies` |
6. **Relations are not properties.** A host's open ports, its services or a
   domain's addresses are other assets and relationships (a port is a
   `host:port/proto` service, `exposes`); lists show them as computed
   columns (`findings.open`, a service count), never as a stored property.
7. **Old names are synonyms, or gone.** A renamed key keeps its old name as
   a synonym only where stored data or a scanner writes it; every write path
   folds it (`asset.NormalizeProperties`: a list merges, a scalar moves with
   its type kept) and migration `001333` folded the rows written before.
   A name nobody writes is deleted, not aliased.
8. **Custom and third-party keys** use the `x_` prefix, show under "Other"
   and are never read by name in platform code.

**CTIS technical blocks are promoted, not stored.** A CTIS report carries a
domain's, an IP address's, a service's or a certificate's facts in a
technical block (`technical.domain`, …). Every write path (ingest, REST,
import) calls `asset.NormalizeAssetProperties`, which first moves each
block's fields to the stored type's flat keys (`asset.PromoteTechnicalBlocks`)
and then folds synonyms:

| Block | Fills | Renamed fields | Not kept |
|---|---|---|---|
| `certificate` (certificate assets) | `subject_cn`, `sans`, `issuer_cn`, `issuer_org`, `serial_number`, `not_before`, `not_after`, `signature_algorithm`, `key_algorithm`, `key_size` | `fingerprint` → `fingerprint_sha256`, `self_signed` → `is_self_signed`, `expired` → `is_expired` | — |
| `domain` (domains, subdomains) | `registrar`, `registered_at`, `expires_at`, `nameservers`, `whois`, `dns_records`, and from the records `dns_record_types`, the first CNAME as `cname_target`, A/AAAA values in `ip_addresses` | — | registration keys on a subdomain (it has none) |
| `ip_address` (IP assets) | `version`, `hostname`, `asn`, `asn_org`, `country`, `city`, `geolocation`, `ports` (the port summary) | — | on other classes only `address` (→ `ip_addresses`) and a host's `hostname` apply |
| `service` (services, applications) | `port`, `protocol`, `transport`, `product`, `version`, `banner`, `cpe`, `state`, `tls_version` | `name` → `service` (open port) or `server` (HTTP); `tls` → `has_tls` (recorded only when seen); `auth_required` → `is_auth_required` | `tls_cert_*` (the served certificate is a certificate asset), `extra_info`, `auth_methods` |

A flat value already on the asset wins over the block's. A block's fields
describe assets of its own class: an IP block's `version` never becomes an
application's version. Migration `001340` promoted the blocks of rows
written before; no reader looks inside a block any more.

## One inventory, typed by the registry

Every asset type is a filter of `/assets`, never a page of its own:
`/assets?types=host`, or `&sub_type=iam_user` for an alias. With one type
selected the list renders from the registry (`GET /api/v1/asset-types`): the
type's `columns` by attribute kind and property format, its facet
attributes as server-side filters (`properties=key:value`), a count per
yes/no attribute (stats `count_by`, schema keys only, at most 10), the
create/edit form from its attributes (schema keys only), and its row
actions. Only API operations a single type supports (repository scan and
sync) are listed by type, in one web module.

The category view is the inventory overview: one card per registry lens
with its types and what needs attention. `GET /api/v1/assets/overview`
counts the caller's assets per (lens, type, sub_type) in one GROUP BY over
the data-scoped rows: the in-inventory total (attribution confirmed,
dependency, monitor only or none, so a card equals the list it opens), the
unowned, high-risk and first-seen-this-week ones, and the names in the
review queue.

A lens is a filter too: `/assets?lens=code` asks the list and stats for
`lenses=code`, which matches the stored
`asset_lens`. It is not a list of types: an alias stored under another
type's name (a container registry is `storage`/`container_registry`)
belongs to its own lens. An overview card links to its lens, and its
high-risk count to `min_risk_score=70`, the threshold of the count.

The lenses are the inventory's quick views: while `/assets` is open, the
sidebar lists All assets, every lens that holds one of the caller's assets
and "Other" (types outside every lens, `?types=`) under the Assets row, each
with its count. The counts come from the same data-scoped `/assets/stats`
response the list reads, so the sidebar adds no request and a count equals
the list it opens. The list names the open view and its total in its first
line. A type is a filter of the view (the Type facet, `?types=`), not a
second row of pills. The list has no metric strip: its numbers are the
quick-view counts and the facet counts.

Filters are chips in one row under the toolbar: what the default list hides
(names awaiting review and names marked not ours, with Show; the chip
states the rule without a figure, because the list's answer does not carry one
and a difference of totals is not that number), then every
active filter as "Field is value" with a remove button, then Add filter. Add
filter lists the facet registry (`web/src/features/assets/lib/inventory-facets.ts`)
by group, searchable, and a picked facet opens its own editor, which applies
as you tick. Every URL filter has a chip, including the ones that are not
facets (crown jewels, risk score, coverage, tags, date windows), so nothing
narrows the list unseen. Below the `lg` breakpoint the same facets open in a
sheet. The tag list and business unit names load only when something shows
them.

Rows are compact (one line) by default. The Name cell cuts a long name in
the middle with a copy button; a certificate shows its `subject_cn` with the
stored name below and its `sans`, issuer and expiry in the tooltip. The Type
cell is the registry's label for the row's type or sub-type alias.

## Needs attention

Assets › Needs attention (`/assets/attention`) is the data-quality queue.
Its reasons are route tabs: No owner (`has_owner=false`), Criticality not
set (`criticalities=none`) and Not scanned (`coverage=uncovered`) list the
inventory under that one filter, with the default attribution, the same
table and the same bulk bar (set owner, set criticality, tags); each links to
the same filter in the inventory. Relationships (`/assets/suggestions`,
module `relationships`) and Possible duplicates (`/assets/duplicates`) are
the other reasons and keep their URLs. Rows come from the data-scoped asset
list, so a reader sees only their own assets. Unplaced
(assets in no hierarchy group) and the union view follow with the group
hierarchy.

### The counts: `GET /assets/attention/summary`

One read gives every reason's count (`validate_primary`, `decide_monitoring`,
`unscanned`, `no_owner`, `context`, `missing_details`, `missing_link`,
`owner_not_confirmed` (see [owner-confirmation.md](owner-confirmation.md)), `relationships`, `duplicates`, each `{count, capped}`), for the tab's number,
the "N reasons need work" line and the reasons list, plus the inventory health
figure `not_seen_lately` (stale assets; see
[inventory-health.md](inventory-health.md)). Same permission as the asset list
(`assets:read`).

- **No drift from the lists.** Each asset reason is counted with the very
  params its queue lists with (`assetlist.AttentionReasons`, the web's
  `ATTENTION_FILTERS`; a web test compares the two), compiled by the list's
  own `CompileList` as the caller: tenant first, then the caller's data scope
  and the hidden program assets. The figure is the list's `total`, exact up to
  10,000 and capped there (`capped: true`).
- **Relationships and duplicates** are counted over the caller's data scope
  too (a suggestion pair or a review with an asset the caller cannot see is
  not counted, as in its list). Duplicates stop at the 100 reviews the page
  lists. `relationships` is left out when the relationships module is off.
- **One connection, one count per reason.** The five asset counts run one
  after the other in a single read transaction, each as its own statement with
  the list's 5 s timeout (the list's `count(*) ... LIMIT 10001`). A single
  `count(*) FILTER (WHERE ...)` over the tenant was measured and is not used:
  it reads every row of the tenant instead of stopping at the cap, and the
  monitoring-state predicate is evaluated once per reason per row. At 200,000
  assets it took 7.5 s (over the timeout) against 3.8 s for the bounded counts.

## Tag filter

`GET /assets` filters by tags in three ways, combinable with each other and
every other filter:

- `tags=a,b`: assets carrying any of them (`tags_mode=any`, the default),
  or every one of them (`tags_mode=all`);
- `exclude_tags=c,d`: leaves out assets carrying any of them (an asset with
  no tags is kept).

Each list takes at most 20 tags of at most 50 characters. A tag matches the
user `tags` and the platform-derived `system_tags` (program links, RFC-065).
For a non-owner a system tag counts only through programs not hidden from
them, for including and excluding alike, so neither says which assets a
hidden program covers. The overlap test uses the GIN indexes on `tags` and
`system_tags`; "all" uses it as the index prefilter and checks each tag.

`GET /assets/tags` is the tag vocabulary of the filter panel and the tag
editors: the tags of the assets the caller may list (tenant and data scope),
most used first, narrowed by `prefix`, `q` (substring) or `type`. With
`include_system=true` it also returns `system_tags`, with the same "not
hidden from a non-owner" rule. The panel shows no per-tag counts: counts
that ignore the other active filters would disagree with the list. System
tags are listed in their own group and are read-only (never editable on an
asset).

## Three layers: source record, link, canonical row

| Layer | Asset | Service |
|---|---|---|
| Per-source record | `asset_sources` (`contributed_data`, run tag) | `service_sources` |
| Correlation link | `asset_sources.linked_by` / `linked_run_id` (view `asset_links`) + RFC-028 `asset_identifiers` | through the asset |
| Canonical row | `assets` | `asset_services` |

**At ingest.** Ingest upserts the source record and matches inline on
strong keys only (an RFC-028 strong identifier or an exact name).

**The correlation job.** It is single-flight per tenant and scan zone,
and runs after scan runs (5-minute debounce) and nightly. It:

1. proposes windowed hostname and IP matches to dedup review (the IP
   window defaults to 3 days);
2. recomputes preferred fields (RFC-003 source priority was withdrawn; the
   precedence rule is decided when this job is built);
3. writes the snapshot used by the rollups.

**The zone boundary.** Private addresses (RFC 1918, ULA, CGNAT) are keyed
by (zone, address), so two zones never merge `10.0.0.5`. Public addresses
and names correlate tenant-wide.

**Merge and split.** Merge is `ApproveAndMerge`. Split is
`POST /api/v1/assets/{asset_id}/split`. Both are audited.

**Gone.** "Gone" is decided only inside the targets, ports and zone a
completed run covered. A gone service becomes `closed` and a gone asset
`stale`; neither is ever deleted.

## Tables

| Table | Purpose | Phase |
|---|---|---|
| `asset_types.class`, `assets.asset_class`, `assets.asset_lens` | Class and lens from the registry, denormalised for facets | P0 |
| `asset_services` (evolved) | Service rows; typed HTTP/TLS/network columns; `legacy_asset_id`; `open_finding_count`, `max_open_severity` | P0 |
| `assets` (+ `dns_a`, `dns_aaaa`, `dns_cname`, `dns_resolved_at`, `apex_domain`, `system_labels`) | DNS belongs to the name | P0 |
| `findings.service_id` | Which service a finding is on ("Issues found") | P0 |
| `technologies`, `technology_categories` | Global catalog imported from webappanalyzer (GPL-3.0), pinned per release | P0 |
| `service_technologies` | Detected technology + version (`version_key int[]` for comparisons) per service | P0 |
| `labels`, `label_assignments` | Label definitions; provenance for system and policy labels. Custom labels stay in `tags` arrays | P0 |
| `saved_filters` | Named OQL queries, visibility private/tenant/roles | P0 |
| `inventory_facet_counts` | Per-tenant snapshot for unfiltered facets, with `computed_at` | P0 |
| `asset_groups` (+ `kind`, `subject`, `query`, `origin`, `cadence`, run fields, counts) | Static and dynamic groups | P0 |
| `asset_group_service_members` | Static groups of services | P0 |
| `asset_policies`, `asset_policy_runs`, `asset_policy_effects` | Policy engine | P1 |
| `inventory_change` | Transactional outbox of inventory changes (`origin`, `chain_depth`) | P1 |
| `inventory_observations` | Change-only facet history (shared with RFC-036 P4) | P1 |
| `inventory_daily_rollups` | Trends; 400 days daily, then monthly | P1 |
| `service_sources`; `asset_sources` (+ `tenant_id`, `last_seen_run_id`, `linked_by`, `linked_at`, `linked_run_id`); view `asset_links` | Per-source records and correlation links | P1 |
| `scope_exclusions` (+ `applies_to`, `pattern_kind`, `effect`, `exclusion_kind`) | One exclusion model | P1 |
| `service_screenshots`, `screenshot_phash_bands` | Re-encoded captures and similarity index | P2 |
| `discovery_edges` | Lineage for candidates, assets and services | P3 |
| `content_releases` | New nuclei templates per content version | P4 |

Every table that references `assets` must be added to
`server/internal/infra/postgres/asset_merge_plan.go`.
`server/tests/integration/asset_merge_coverage_test.go` fails otherwise.

## OQL cheat sheet

```
port:443,8443                 any of
-label:staging                NOT
host:*.staging.acme.com       wildcard (one or more labels)
ip:10.0.0.0/8                 CIDR containment
tech:jquery tech.version<3.5  technology and version compare
tls.expires<30d               relative time (from now)
first_seen>-7d                within the last 7 days
(title:*jenkins* OR tech:jenkins) is.public:true
title="Sign In"               exact, case-sensitive (":" is fuzzy)
tls.issuer:*                  field is non-empty
services:(port:22 AND banner:*OpenSSH_7*)   one service must match all
source:nessus port:3389       restrict to one source's records
```

- Juxtaposition means AND. `OR`, `NOT` and parentheses work as usual.
- Fields come only from the registry in `server/internal/app/oql`.
- Values are always bound parameters.
- The compiler always adds the tenant predicate and, for non-admin
  callers, the data-scope predicate.
- Limits: 2,000 characters, 64 clauses, depth 8.
- `POST /api/v1/oql/validate` returns the canonical form, an English
  explanation and any errors.

## Facets and group-by

- `GET /api/v1/services/facets?q=&fields=&size=` returns value counts per
  field.
  - With facet-menu queries, each field is counted without its own
    clause (multi-select).
  - Unfiltered requests read the snapshot and return `"source": "snapshot"`
    with `as_of`.
  - Filtered requests run live, per field, under a 1.5 s timeout.
  - A field that times out returns a bounded-sample count marked
    `"exact": false`.
- `GET /api/v1/services/groups?group_by=<field>&q=` returns groups with a
  count, the first `items_per_group` services, and a `query` string.
  - Paging inside a group: `GET /api/v1/services?q=<that query>`.
  - Export: `POST /api/v1/services/exports {q}`.
  - Scan: `POST /api/v1/scans/preview {selection: {q}}`.
- Supported `group_by` values: `tech`, `port`, `label`, `domain`, `host`,
  `ip`, `cname`, `status`, `title`, `server`.

## The target gate

```
allowed(t) = not archived
         AND attribution allows active checks (NULL = legacy confirmed)
         AND not excluded (name, aliases, resolved IPs, lineage ancestors)
         AND tier <= ceiling
         AND tool accepts the type
```

It runs at:

- scan trigger;
- RFC-030 claim;
- every pipeline hop;
- `POST /scan-workflows/runs` with targets;
- the scan-coverage dispatcher;
- quick scans;
- policy-triggered scans;
- validation re-checks.

It returns `allowed[]` and `skipped[{target, reason}]`.
`POST /api/v1/scans/preview` shows the same result before a scan is
created, and returns a `preview_token`. The token is valid for 15 minutes.
The gate runs again at dispatch whatever the preview said.

## Exclusions

| Pattern | Matches |
|---|---|
| `acme.com` | that name only |
| `*.acme.com` | `acme.com` and every name below it (RFC-054 §4.1); add an exclusion of exactly `acme.com` for the subdomains only |
| `test.*.acme.com` | exactly one label in the middle |
| `10.0.0.0/8`, `10.0.0.1-10.0.0.9` | addresses |

- **Approval.** The approval workflow from migration 267 is unchanged.
  Approved, active, unexpired rows count; a requester cannot approve their
  own exclusion.
- **Discovery.** Collectors and ingest do not create anything from a
  discovery source that matches. A tenant-targeted name that matches is
  created **archived** with `archived_reason = excluded:<id>`.
- **Dispatch.** The gate.
- **Graph cut.** When an exclusion is approved, descendants in
  `discovery_edges` whose every path to a root passes through an excluded
  node are archived with `excluded_ancestor:<asset_id>`.
- **Reversal.** Removing, rejecting or expiring an exclusion un-archives
  exactly the rows archived because of it.
- **Never delete.** No exclusion path deletes an asset.

## Policies

**Lifecycle:**

1. Draft. A new policy is disabled.
2. `POST /asset-policies/{asset_policy_id}/preview` returns the count,
   samples, per-action effects and cap warnings.
3. `/enable` is accepted only with a preview that matches the current
   definition and is less than 24 hours old.
4. Runs happen on triggers (`discover`, `change` with facets,
   `schedule`) or manually through `/run`.
5. Any edit disables the policy again.

**Actions:** `add_label`, `remove_label`, `notify`, `archive`,
`mark_out_of_scope` (a pending exclusion, through approval),
`set_criticality`, `set_owner`, `trigger_scan` (through the gate, the
budget and a second approver). There is no delete.

**Safety:**

- **Self-origin skip.** A policy never fires on its own changes
  (`origin = policy:<id>`).
- **Depth.** Chain depth is limited to 3.
- **Caps.** Per-run caps: 1,000 subjects; archive min(100, 5 %).
  Exceeding a cap pauses the policy as `paused_needs_confirmation`.
- **Breaker.** Three capped runs in a row set `disabled_breaker`.
- **Tenant ceilings.** At most 50 enabled policies and 10,000 effects per
  hour.
- **Audit.** Every effect is recorded in `asset_policy_effects`. One
  audit-log entry per run.
- **Restore.** `POST /assets/bulk/reactivate {selection: {policy_run_id}}`
  restores a run's archives.

## Screenshots

**Capture on the sensor** (`octm-shot`):

- Chromium sandbox on, non-root, 512 MB, 20 s;
- the host is pinned to the scanned IP;
- private, metadata and non-HTTP requests are blocked unless the zone is
  internal and the address is in scope;
- no downloads, service workers or persistent profile;
- egress through the zone's RFC-034 profile.

**Upload** to `POST /api/v2/sensor/screenshots`.

**On the API:**

- decode the PNG and re-encode to WebP (400 KB cap) plus a 320-px
  thumbnail (40 KB cap);
- recompute the pHash;
- store at `screenshots/<tenant>/<sha256>.webp` through `FileStorage`;
- never store SVG or the original bytes.

**Serving:**

- path: `GET /api/v1/services/{service_id}/screenshots/{screenshot_id}/image`;
- requires `assets:read` and data scope;
- headers: `image/webp`, `nosniff`, `CSP: default-src 'none'; sandbox`,
  `CORP: same-origin`;
- no public or presigned URLs.

**Clusters:** Hamming distance ≤ 3 is matched immediately through four
16-bit bands; distance 4–6 is matched by the nightly reconcile.

**Retention:** 30 days, but the latest capture per live service is always
kept. The default quota is 5 GB per tenant; when it is reached, capture
pauses with a visible warning.

## Change kinds and alerts

| Kind | Source facet |
|---|---|
| `asset_created`, `service_created` | insert |
| `service_closed` | ports, after two consecutive misses |
| `cert_changed`, `cert_expiring` (30/14/7/1 d) | tls |
| `tech_added`, `tech_removed`, `tech_version_changed` | tech |
| `title_changed`, `status_changed`, `server_changed` | http |
| `dns_changed` | dns |
| `screenshot_changed` | screenshot (pHash distance > 10) |

- Alerts are per-tenant digests through the outbox.
- A notification integration can filter them with an OQL query.
- The `new_asset` notice is queued in the database and sent by one server
  copy per window ([change detection](./change-detection.md#3-notification-new-internet-facing-assets)).

## Honest numbers

Every metric in `/inventory/trends`, `/inventory/distributions`, the facet
responses and `/inventory/content-checks` carries one of:

- `status: ok`;
- `status: partial`, which lists the missing days;
- `status: insufficient_data`, with a `reason`.

Counts carry `exact: false` when they are a lower bound. Lists cap the
total at "10,000+". Trends are never back-filled from before the first
observation, and days are never interpolated.

## Performance targets

See [RFC-042 §7](../rfcs/RFC-042-asset-inventory-v2.md#7-performance-targets).
In short, at 100k services per tenant:

| Operation | p95 target |
|---|---|
| List | ≤ 300 ms |
| Filtered facets | ≤ 600 ms |
| Group-by page | ≤ 600 ms |
| Dynamic group resolution at dispatch, 10k members | ≤ 2 s |

The `server/tests/perf/inventory` fixtures and the `EXPLAIN` guard tests
hold these targets.

## Related assets

An asset's relationships are read as groups, one per relationship type and
direction seen from the asset ("Resolves to" and "Names that resolve here" are
two groups of `resolves_to`). `GET /api/v1/assets/{id}/relationships/groups`
(`assets:read`, relationships module) returns each group's total and its first
rows, most critical related asset first, with the related asset's type,
status, criticality, exposure and last seen and the edge's discovery method,
confidence and `last_verified` (refreshed each time a scan reports the edge
again). With `type` and `direction` it pages through one group (`offset`,
`limit` up to 100, `q` for a name search), so an application running on
thousands of hosts is read a page at a time instead of being cut at the
list endpoint's page size.

Data scope: the asset itself must be in the caller's scope (404 otherwise, as
for every asset sub-resource). An edge whose other asset is outside the scope
is never returned; only their number is, as `hidden_count`, over all of the
asset's edges, never narrowed by `type` or `q`, so a search cannot be used to
probe the names of assets the caller may not see. Every query is bound to the
tenant, edges and assets alike.

Deeper reads (the neighborhood up to three hops with clusters, and the
discovery lineage) are in [asset-relationships.md](asset-relationships.md).

## Related

- [RFC-042](../rfcs/RFC-042-asset-inventory-v2.md): the design and the
  owner decisions.
- [RFC-036](../rfcs/RFC-036-easm.md) and [easm.md](easm.md): seeds,
  attribution, candidates and the review queue.
- [change-detection.md](change-detection.md): state history and the
  existing triggers.
- [asset-identity-resolution.md](asset-identity-resolution.md) and
  [RFC-028](../rfcs/RFC-028-asset-identity-model.md): identity and merge.
- [scan-orchestration.md](scan-orchestration.md) and
  [RFC-030](../rfcs/RFC-030-scan-work-distribution.md): dispatch and
  claim-time chunks.
- [notification-system.md](notification-system.md): the outbox and its
  channels.
