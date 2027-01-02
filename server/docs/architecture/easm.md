# External Attack Surface Management (EASM)

> **Status: RFC-036 accepted (decisions O1–O10); implementation in progress,
> P0 first.**
> This document describes how EASM works in OpenCTEM today and the
> architecture RFC-036 builds towards. Each section marks what is **built**, what is **partial** and what is
> **planned**. The reasoning, the source survey, the ranked gap list and the
> phased plan are in
> [RFC-036](../rfcs/RFC-036-easm.md). Update this page in the same PR whenever
> a phase ships.

EASM answers four questions about the internet-facing assets an organisation
owns or is responsible for:

1. **What do we have on the internet?** Discovery, starting from seeds.
2. **Is it really ours?** Attribution, with confidence and evidence.
3. **What is wrong with it?** Non-intrusive assessment.
4. **What changed?** Continuous monitoring.

The answers feed the existing CTEM registers (assets, exposures, findings) and
the P0–P3 priority engine. EASM adds no new score.

**Scope.** Only the customer's own attack surface, scanned under the customer's
authorization. Active scanning follows RFC-030 politeness and RFC-034 rules: the
scanner backs off when a target throttles or blocks it and never evades. A
third-party / vendor-risk mode would be a separate decision (RFC-036 §7). If it
is ever built, it uses only passive public data.


## One definition of "internet-facing"

An asset is internet-facing when its exposure is `public` **or** a source
reported it reachable from the internet (`is_internet_accessible`). Every
surface uses that one rule, never one column alone: `asset.InternetFacing` /
`(*Asset).IsInternetFacing` in Go, `asset.InternetFacingSQL(alias)` in SQL, and
the API field `internet_facing` on an asset (the `internet_facing` list filter
and the `by_internet_facing` stats facet). The inventory strip and facet, the
asset drawer, Crown jewels, the attack surface overview
(`internet_facing_assets`, `critical_internet_facing_assets`), the exposed
services of the EASM summary, filters and groups of custom queries, the freshness
importance rule, program metrics and software matches all read it.

"Newly exposed" is one computation too: the state-history changes that made an
asset internet-facing (`asset.NewlyExposedHistory`), counted the same way by
Assets › Activity (`/state-history/counts`) and the attack surface overview
(`newly_exposed`).

## 1. Flow

Discovery roots are permanent domain scope entries with `discovery` on
(RFC-054). The API side is passive; the sensor side is gated at every hop.
Cadences are the coverage rules in `configs/asset-types.yaml` (`coverage:`).
The collectors listed in RFC-036 that are not drawn here (passive DNS, cloud
APIs, code hosting organizations, scan-data search engines) are not built.

```mermaid
flowchart TD
  R["scope target: permanent domain entry, discovery on<br/>(CT also: approved domain assets, verified domains)"]
  subgraph API["API, passive: no packets to tenant hosts"]
    CT["certmonitor.Service<br/>crt.sh, Cert Spotter fallback"]
    DNS["easmdns.Service<br/>dns.dangling, dns.email"]
    AT["attribution evidence, noisy-OR<br/>easm.ScopeJoin, easm.ReviewService"]
    GATE["easm.ActiveGate + scan.ResolveDispatchTargets<br/>exclusions, tombstones, wildcard_only, zones"]
  end
  subgraph SEN["Tenant sensor, active: RFC-030 politeness, RFC-034 egress"]
    DS["discover.subdomains 1d, T0"]
    EN["enumerate.subdomains 7d, T1"]
    RD["resolve.dns 1d"]
    PS["scan.ports 7d, requires resolves"]
    HP["probe.http 3d, requires web_port_or_unscanned"]
    VT["vuln.templates 7d on http_service"]
  end
  R --> CT
  R --> DS
  R --> EN
  CT -->|"promote.go: subdomain assets"| AT
  DS -->|"CTIS ingest"| AT
  EN -->|"CTIS ingest"| AT
  AT --> GATE
  GATE -->|"allowed"| RD
  RD --> PS
  PS --> HP
  HP --> VT
  GATE -->|"refused: passive only"| DNS
  RD -->|"ip_address, resolves_to"| AT
  HP -->|"http_service, certificate, technologies"| AT
```

Depth: coverage searches only `domain` assets for subdomains
(`requires: [scope_entry]`), so a subdomain never becomes a root by itself.
Workflow scans chain steps through the hop router
(`internal/app/scanrun/hop_router.go`): at most `stage.MaxHops` = 3 discovery
hops from the run's seeds, `stage.DefaultPerParent` = 5,000 derived targets
per parent and `stage.RunFanoutCap` = 10,000 per run. A T0 stage may take an
unconfirmed name (never a rejected or tombstoned one), a T1 stage only what
`easm.ActiveGate` allows, and a T2 stage is never fed derived targets. Every
decision is a `scan_run_targets` row (seed or derived, parent, hop, the rule
or the skip reason).

**Why the split.** Sending packets to a target belongs on a sensor: the sensor
sits in a scan zone, follows the RFC-030 politeness limits, and has the egress
that RFC-034 controls. The API sends no traffic to customer infrastructure. It
only calls third-party data sources and DNS resolvers. This keeps the control
plane's IP reputation out of scanning and reuses the SSRF-guarded client every
API connector already uses (`pkg/httpsec`).

## 2. What exists today (verified on `develop` 2026-10-02)

| Area | State | Where |
|---|---|---|
| Asset types `domain`, `subdomain`, `certificate`, `ip_address`, `service` (+ recon sub-types), `application`, cloud types | Built | `pkg/domain/asset/value_objects.go` |
| Discovery provenance on assets (`discovery_source`, `discovery_tool`, `discovered_at`, `first_seen`, `last_seen`) | Built | `pkg/domain/asset/entity.go` |
| Exposure fields (`exposure`, `is_internet_accessible`, exposure change timestamps) | Built | ingest `applyCTEMSignals`, `inferAssetExposure` |
| Relationships `contains` (root → subdomain), `resolves_to` (domain → IP); inferred `exposes`, `runs_on` | Built | `internal/app/ingest/processor_assets.go`, `internal/app/asset/relationship_inference.go` |
| HTTP probe server fields: the TLS leaf certificate becomes a `certificate` asset named by its SHA-256 fingerprint (tenant-scoped, deduplicated by name and fingerprint) linked from the service with `serves_certificate` (baseline migration); the service keeps `favicon_mmh3`, `jarm`, `cdn`, `cdn_type`, `waf`, `hosted_by` and, when the sensor asks httpx for it, `asn`/`asn_org`/`asn_country`. Certificate text is capped on every ingest path (`text_caps.go`); a `related_assets` link becomes an edge only for a known type pair and only when the report may change the source asset (RFC-040 §5.3) | Built (api); sensor + sdk-go + ctis PRs open | `internal/app/ingest/report_relationships.go`, `internal/app/ingest/text_caps.go`; ctis `ConvertReconToCTIS`, sensor `internal/recon/httpx` |
| Identity resolution (strong identifiers, 7-day IP window, conflicts to dedup review) | Built | RFC-001, RFC-028, [asset-identity-resolution.md](asset-identity-resolution.md) |
| CT monitoring: crt.sh, `subdomain_discovered` + `certificate_expiring` exposures | Built, with two limits (§6); **runs only while a platform sensor answers CT lookups** (`lookup.ct@1` lookup jobs; otherwise `ct_unavailable_reason: needs_platform_sensor`): the platform makes no CT request itself. CT names keep arriving through `discover.subdomains` (subfinder's crt.sh and Cert Spotter sources) on sensors | `internal/app/certmonitor`, [certificate-transparency-monitoring.md](certificate-transparency-monitoring.md) |
| Certificate assets → `certificate_expiring` / `certificate_expired` / `ssl_issue` exposures; service assets → `port_open` / `service_detected` | Built | `internal/app/exposurebridge/asset_bridge.go` |
| KEV + EPSS (global, daily), P0–P3 priority with internet-accessible and criticality | Built | `internal/app/threat`, `pkg/domain/vulnerability/priority.go` |
| Attack paths and exposure chains from public entry points | Built | `internal/app/attack/path_scoring.go`, `exposure_chains.go` |
| "What changed": state history, `asset_discovered` trigger, throttled new-internet-facing notification | Built | [change-detection.md](change-detection.md) |
| Scope targets and exclusions; exclusions fail closed on every scan | Built | `pkg/domain/scope`, `internal/app/scan/targets.go` |
| Scan zones, default zone for public targets | Built (RFC-023 P1) | [scan-zones.md](scan-zones.md) |
| Verified domains (DNS TXT, re-verified every 12 h) | Built, used only for SSO JIT | migration 000191 |
| Recon wrappers subfinder, dnsx, naabu, httpx, katana; nuclei takeover preset | Built in sdk-go, **not shipped** in any sensor image | sdk-go `pkg/scanners/recon`, the sensor's recon executor |
| Seeds / organisation model | **Missing** | — |
| Attribution confidence and evidence on assets | **Missing** (`asset_sources` has a confidence column but no writer) | migration 000014 |
| Passive sources other than crt.sh; cloud connectors | **Missing** (providers declared, no clients) | `pkg/domain/integration/entity.go` |
| Subdomain takeover (DNS part), email security (SPF/DMARC/MTA-STS/TLS-RPT) | **Built** (RFC-036 P1): daily DNS-only checks, [easm-dns-checks.md](easm-dns-checks.md) | `internal/app/easmdns` |
| Takeover confirmation on sensors, lookalike domains | **Built** since this table was written: §4p, §4l | `internal/app/easmdns/takeover.go`, `internal/app/easm/lookalikes.go` |
| Open buckets | **Missing** | — |
| Chained discovery steps (step output → next step input) | **Built** since this table was written: hop router, at most 3 hops (§1) | `internal/app/scanrun/hop_router.go` |
| Change facets beyond appear/disappear/exposure (DNS, ports, certs) | **Missing**: `dns_change`, `port_closed`, `service_changed`, `subdomain_removed` have no producer | `pkg/domain/exposure/value_objects.go` |
| Hosted scanning from published IP ranges | **Missing**: `CanUsePlatformSensors` is false in OSS | `internal/app/adapters.go` |

### UI

| Page | State |
|---|---|
| `/attack-surface` | Real, over `GET /attack-surface/stats`; the trend fields are hard-coded 0 in the API |
| `/attack-surface/external` | Partial: client-side over the first 100 assets; the "Expiring certs" card is always 0 |
| `/assets/{domains,certificates,ip-addresses,websites,services}` | Real lists over `/assets?types=`; certificates without `not_after` show as valid; websites without a status show 200 |
| `/assets/changes` (Activity: inventory changes, and value changes with `?view=values`) | Real |
| `/attack-paths`, `/exposures` | Real |
| `/exposures/{vulnerabilities,secrets,code,misconfigurations}` | Partial: side cards show tenant-wide numbers |
| `/scope`, `/scoping` | Real |

No EASM page is a `useDashboardStats` scaffold. The planned pages (§7) must
each have their own endpoint. The UI CI test `sidebar-no-scaffolds` enforces
this for the sidebar.

## 3. Seeds and authorization (partly built)

A **seed** is a fact the tenant asserts about itself, and discovery starts from
it. Seed kinds: organisation name, brand, root domain, ASN, CIDR, cloud
account, GitHub organisation, mobile publisher, analytics or tag ID, favicon
hash. Seeds sit in Scoping › Boundaries next to targets and exclusions.

| Ownership proof | What it allows |
|---|---|
| None (asserted) | Passive collection; T1 active assessment of confirmed assets |
| DNS TXT (`verified_domains`, reused from SSO) or cloud connector | Auto-confirmation of names under the domain; eligible for T2 intrusive checks on opt-in |

Exclusions always win, as today. An asset is actively scanned only when it is
attributed `confirmed` and inside a scope entry.
Candidates and dependencies get passive (T0) checks only.

**Seeds are scope entries (migration 001262, RFC-054).** The
separate `easm_seeds` table and `/api/v1/easm/seeds` are gone. A root domain
to discover from is the permanent scope entry `*.example.com` with
`discovery` on (`POST /api/v1/scope/targets`: approvers, step-up, approvals,
guardrails, audit; RFC-054 §6.1). The Certificate Transparency monitor and the
DNS checks watch every permanent domain entry with discovery on (origin
`scope_target`); names under it are confirmed into the inventory (RFC-054
§4.3). Existing seeds were folded into entries with `origin: seed_migration`.
Only scope entries authorize active probes; a verified domain is proof only.

**Web.** Settings › Scope (`/settings/scope#proof`) has a **Proved
domains** section when the `attack_surface` module is on: prove control of a domain
with a DNS TXT record (`/api/v1/easm/verified-domains`); SSO domains are shown
read-only. Code: `web/src/features/attack-surface/components/easm-domain-proof.tsx`.

## 4. Attribution

**Built (P0, migration 000324).** `asset_attributions` holds per asset a
state, a confidence 0–100 and the strongest rule; `easm_evidence` holds one row
per (asset, rule, source) with the technique, the source and the observed
datum. It is a side table, not columns on `assets`: the asset write paths each
list their columns, and a column one of them forgets is silently dropped. An
asset without a row is a legacy asset and counts as confirmed, so nothing in
the inventory changed meaning.

| Piece | Where |
|---|---|
| Rules, noisy-OR, O4 decision, `Merge` (automation only raises; a human decision stands) | `pkg/domain/attribution` |
| Storage, tenant-scoped writes (a foreign asset id writes nothing) | `internal/infra/postgres/attribution_repository.go` |
| First producer: CT promotion (`fqdn_under_verified_root` 0.99 → confirmed; `fqdn_under_asserted_root` 0.85 → needs_review) | `internal/app/certmonitor/promote.go` |
| Second producer: sensor reports (decision O8, narrowed by decision E7). A report bound to a command the tenant's own sensor ran: an asset that **is** one of the command's targets (same host or repository path, or an address inside a listed range) gets `tenant_scanned` (0.95, strong) with sensor, command, step run, pipeline run, scan, tool, report id and time; an automatic record is re-evaluated unless it is `needs_review` or `rejected` (a scan never takes a name past review). A name the scan **found** under a target (subfinder child, resolved address, auto-created root domain) gets `tenant_scan_discovered` (0.60, medium, never confirms alone); a new internet-facing one gets a `needs_review` record, or `confirmed` with `fqdn_under_verified_root` evidence when it is at/under a verified domain. An unsolicited sensor report gives a new internet-facing asset a `candidate` record and no evidence. A person's decision is never touched; an existing asset without a record keeps none. Server-side ingests (CT promotion, uploads) never come here, with one exception: a report from an edge sensor link ([external attack-surface sync](external-asm-sync.md)) gives every asset it wrote `edge_reported` evidence (0.60, medium, never confirms alone, source `edge-link:<link>`), so a name only the edge saw stays a candidate unless the scope join or a verified domain confirms it. `root_domain` in a report must be a registrable strict parent of the reported name (`publicsuffix`), otherwise no domain is created | `internal/app/ingest/scan_attribution.go`, `internal/app/easm/scanned.go`, `internal/infra/postgres/easm_scan_evidence_repository.go` |
| **Certificate SAN promotion** (third producer). The subject alternative names and the subject CN of every TLS certificate an ingest writes (any producer: httpx, tlsx, nuclei, uploads; not CI-run reports) go through the CT promotion path (`promote`, one mechanism). A name is proposed only when it is strictly below one of the tenant's roots (the CT roots: attributed domain assets, verified domains, permanent scope entries with discovery on), so a shared CDN or hosting certificate never creates an asset for a foreign name. Names are lower-cased without a trailing dot; wildcard SANs (`*.x`) are skipped, as in CT (a wildcard proves no host of the base name exists); addresses, junk and names of a certificate that lapsed more than 90 days ago are skipped; at most 100 names per certificate, 1000 certificates per report, and 500 new assets per ingest (the rest arrive with the next report that carries the certificate). New names become `subdomain` assets with `discovery_source = certificate` and `discovery_tool` = the reporting tool, and every proposed name (new or existing) gets one `certificate_san` evidence row (0.40, **weak**, source `certificate_san`) whose datum names the certificate asset id, its name, issuer, expiry, the tool and the root: the lineage. A certificate never confirms or scopes a name on its own: a new name is a `candidate`; the scope join (decision S4) still confirms a name a permanent scope entry covers, exactly as for CT names; other evidence (CT under a verified domain) raises it as usual. Excluded names, names under an excluded root, an existing name whose dedicated address is excluded (the CT sweep applies the same address rule to its own names) (its address properties or `resolves_to` relations, `scope.PropagatingAddresses`; shared front ends do not propagate) and any tombstoned name are skipped, and an existing asset gets no evidence for them. An existing asset keeps its standing (a legacy asset keeps no record; automation only raises). Best-effort after the report's assets are stored: a failed lookup (roots, exclusions, addresses, tombstones) promotes nothing and never fails the ingest. Every lookup and write is tenant-scoped; the promoting ingest runs under the report's tenant | `internal/app/ingest/cert_names.go`, `internal/app/certmonitor/san.go`, `internal/app/certmonitor/promote.go` |
| **Children follow their host** (research/117 F1). A service, certificate or web endpoint (application) with an automatic `needs_review`/`candidate` record is linked to the one host it was seen on: by a stored relationship of the same tenant (`exposes` host → service; `serves_certificate` service → certificate, which follows the service's host) or by the host part of its own name (`host:port`, a URL). A child with two or more candidate hosts is not linked. While linked (`asset_attributions.follows_host_id`, a composite tenant FK, cleared when the host is deleted) the child carries the host's state: every write to the host's record (a person's decision, the scope join, a re-evaluation) cascades to its automatic children in the same transaction, automation never moves the child on its own, and a person's decision on the child itself clears the link. The review queue and its counts list the host only, with `children` (count by type). Linking runs after every sensor report and at the start of every scope-join run (one system audit event `asset.attribution_children_linked` per run that links); migration `attribution_children_follow_host` linked the existing pending children of pending hosts by relationship, without changing any state | `internal/infra/postgres/attribution_hosts.go`, `internal/app/easm/scope_join.go` (`linkChildren`), `internal/app/easm/scanned.go` |
| CT roots from domain assets: only approved ones (not `needs_review`, `candidate` or `rejected`), so a sensor-created domain cannot widen the CT watch list | `internal/app/certmonitor/service.go` (`gatherRoots`) |
| Active-scan ownership gate on every active-scan path (typed targets and group members alike): refused when the asset's record is not `confirmed`, when the name or a parent of it was rejected (record or live tombstone), and when an internet-facing asset has **no record** and is inside no active scope entry (`unattributed`; only entries authorize, a verified domain is proof of control). Create, clone, import, quick scan and `POST /commands` refuse the request; a run skips the target with a warning; the dispatch gate refuses it. Generic reason to the caller, specific state in the log. Details: [active-probe-gate.md](active-probe-gate.md) | `internal/app/easm/active_gate.go`, `internal/app/scan/ownership.go` |
| **Scope join** (RFC-054 §4.3, decision S4). A declared, permanent scope entry is an ownership claim: a name an active, non-expiring domain scope target covers (`x`, `*.x`) gets `matches_scope_target` (0.99, strong) and is confirmed without review; an IP address only when an IP, range or CIDR entry contains it (a name lends its address nothing). Exclusions, tombstones and rejected parent names win; a person's decision is never touched; confirmation is not proof (platform sensors still need a verified domain). Applied to CT promotion and to new names a tenant scan found. The `scope-join` controller re-evaluates every tenant's automatic `needs_review`/`candidate` records at start-up (the backfill) and every 6 h; the scope service asks for a run of the tenant after every committed change that can confirm a name (an entry created in effect, approved, activated or updated; an exclusion deleted, deactivated or shortened), debounced and serialized per tenant (`easm.JoinScheduler`). An apply response carries `join.confirmed_count` and `assets_filter.covered_by` (data-scoped); `POST /scope/targets/preview` gives `would_confirm`; `GET /assets?covered_by=<entry id>` lists them. Each run that confirms names writes one system audit event `asset.attribution_auto_confirmed` (count and up to 50 names). Removing the entry keeps the asset, its record and findings; active checks stop at once (`out_of_scope`) | `internal/app/easm/scope_join.go`, `internal/app/easm/join_scheduler.go`, `internal/app/scope/join.go`, `internal/infra/postgres/attribution_scope_join.go`, `internal/infra/controller/scope_join.go` |
| `GET /api/v1/assets/{id}/attribution` (assets:read) and `PUT` (assets:write, audited `asset.attribution_decided`) | `internal/infra/http/handler/asset_attribution_handler.go` |
| **Exclusion in the attribution view.** An asset an active scope exclusion covers answers `scope_status: "excluded"`, `active_checks_allowed: false` and `active_checks_blocked_by` / `blocked_code` `excluded`, with no `covered_by`: what a scan does, because the dispatcher drops an excluded target before any ownership or scope check, so the asset page offers no Scan now. The match is the scan's: the asset's name, the host of a URL, its recorded addresses, and the addresses its name resolves to in the inventory (shared front ends never propagate, `scope.PropagatingAddresses`), against the tenant's approved, active, unexpired exclusions (`scope.Service.ExcludedTargets`). Tenant-scoped, after the caller's data scope check; a failed lookup answers `active_checks_allowed: false` (fail closed). The response only gains the `excluded` value; no field or request is added | `internal/app/easm/asset_exclusion.go`, `internal/infra/http/handler/asset_attribution_handler.go` |

**Rejection tombstones (P2, migration 000775).** When a person marks a
domain or subdomain as not the tenant's (asset page or review queue), the
lowercased name and the rules that supported it are kept in
`easm_tombstones`, in the same transaction as the decision. CT promotion does
not propose that name again, even after the asset is deleted, unless it is now
supported by a rule that was not there at rejection (for example the domain
was verified since). Certificate SAN promotion never proposes a tombstoned
name, whatever rules it was rejected with: its weak rule must not bring a
rejected name back. Reversing the rejection removes the tombstone; tombstones
expire after 12 months (O7) and each CT sweep purges the tenant's expired
rows. A failed tombstone lookup promotes nothing. All statements are
tenant-scoped (`internal/infra/postgres/easm_tombstone_repository.go`).

**Asset merges** (dedup review, RFC-028) keep attribution: the kept asset
takes the most recent human decision of any merged asset (older decisions stay
in the audit log); without one it keeps its own record, and merged assets'
automatic records are dropped, never demoting a legacy asset. Evidence moves to
the kept asset, one row per (rule, source) with the earliest first sighting
(`mergeAttribution` in `internal/infra/postgres/asset_merge_plan.go`).

Deviation from the plan below, decided for P0 (feed CT names into the asset
inventory, marked unconfirmed): names found under a domain
the tenant did not verify enter the inventory as `needs_review` assets rather
than as candidates outside it. The scan gate keeps them passive. P2's
`easm_candidates` is still where weak (< 50) names will live.

**Planned (P2).** Each candidate carries **evidence** rows (kind, source, observed value, weight,
time). Confidence is the noisy-OR of the evidence weights,
`1 − Π(1 − wᵢ)`, shown as 0–100. Weights start from a rule table (for example:
name under a verified root ≈ 0.99, IP in a seeded CIDR/ASN ≈ 0.9, resource
returned by the tenant's cloud connector = 1.0, TLS SAN shared with a confirmed
name ≈ 0.5, favicon hash match ≈ 0.4). Shared-hosting or CDN evidence counts
against the candidate and points to the `dependency` state.

States: `candidate` → `confirmed` | `rejected` | `dependency` (ours by name,
infrastructure is a provider's) | `monitor_only`. Only strong evidence classes
auto-confirm; everything else goes to the review queue. A rejection is kept as
a tombstone, so the same candidate is not proposed again unless a new kind of
evidence appears. Each rule's precision is learned per tenant from
confirm/reject decisions (a Beta prior per rule), and that adjusts its weight.

Candidates live outside the asset table. A confirmed candidate becomes an asset
through the normal ingest path, so there is still one asset-creation path (the
concern RFC-019 §6 raised). Assets created by tenant-triggered scans keep the
current behaviour and get evidence stamped on them.

## 4a. Overview API (built, P1)

`GET /api/v1/easm/summary` (assets:read, `attack_surface` module, data scope)
answers the overview in one call: surface assets by type (`domain`,
`subdomain`, `ip_address`, `certificate`) and internet-facing services;
attribution counts (legacy assets without a record count as confirmed and are
also reported separately) with the age of the oldest review item; assets first
seen in the last 7 and 30 days and since the latest CTEM cycle was activated
(absent when there is no cycle, never a misleading 0); open external exposures
by severity and type; the ten most severe open external exposures; and CT
monitoring freshness (`ct_monitor_state`). Code: `internal/app/easm`,
`internal/infra/postgres/easm_summary_repository.go`.

## 4b. Review queue and inventory filter (built, P1)

Until P2 adds `easm_candidates`, the review queue is the set of inventory
assets whose attribution is `needs_review` or `candidate`.

| Route | Permission | Behaviour |
|---|---|---|
| `GET /api/v1/easm/candidates?states=&types=&min_confidence=&search=` | `assets:read` | Most confident first, each row with its evidence. Default states `needs_review,candidate`; `states=rejected` lists rejections for undo |
| `POST /api/v1/easm/candidates/decisions` `{asset_ids ≤ 200, state, note?}` | `assets:write` | One statement upserts a human decision for each asset that is the tenant's and not deleted; automation never changes it afterwards. One `asset.attribution_decided` audit event per asset (from, to, `via=review_queue`, the note) |
| `GET /api/v1/assets?attribution=` | `assets:read` | `confirmed` (includes assets with no record), `needs_review`, `candidate`, `dependency`, `monitor_only`, `rejected`, `unknown` (no record), `unconfirmed` (= needs_review + candidate), `approved` (= confirmed + unknown + dependency + monitor_only) |

Both EASM routes sit behind the `attack_surface` module. **Isolation:** every
query pins `tenant_id`; the caller's data scope narrows the queue
(`user_accessible_assets`, as for the asset list) and filters the decision's
asset ids first (`datascope.Enforcer.FilterForCaller`). An asset outside the
scope, of another tenant or deleted is returned in `not_found`; the three cases
look the same. A data-scope lookup error fails the request. Code:
`internal/app/easm/review.go`, `internal/infra/postgres/easm_review_repository.go`.

**Web.** `/attack-surface/review` (assets:read, `attack_surface` module) lists
the queue with each row's evidence in words, with tabs for "Awaiting review"
and "Not ours" and bulk Confirm / Not ours / Dependency / Monitor only for
assets:write; the Overview's "Needs review" row links to it. The asset
inventory (`/assets`) shows only the organisation's assets by default
(`attribution=approved`): names awaiting review and rejected names are hidden
behind a "Show all" link, and the filter panel has an Attribution facet.
Code: `web/src/features/attack-surface/components/easm-review-queue.tsx`,
`web/src/features/assets/lib/inventory-url.ts` (`attributionQuery`).

**Inventory membership (RFC-054 §4.4).** One definition everywhere: an asset
is in the inventory when its attribution is confirmed (or it has no record),
`dependency` or `monitor_only` (`attribution.InInventory`,
`attribution=approved`, SQL `postgres.InInventorySQL`). The review queue and
rejected assets are not counted by the Assets list default, the dashboard
asset totals, the attack-surface stats or the EASM surface, new-asset and
exposed-service counts. Attack-surface recent changes still list them, with
`attribution_state` and `in_inventory: false` ("Added · needs review"). The
review queue answers `covered_by` per item and filters by `reason`; the
summary adds `review_by_reason`; the attribution view adds `scope_status`,
`covered_by` and `blocked_code`.

**Review by rule (RFC-054 §6.7).** `GET /easm/candidates/suggestions` groups
the caller's pending items into candidate rules: wildcards at each label
level up to the registrable domain (never a public suffix or a deny-listed
name), /24 or /48 ranges (never shared, CDN or cloud space: those are listed
individually), each with covered and blocked items, hints and a strength.
`POST /easm/candidates/rules/preview` and `POST /easm/candidates/rules` take
`accept_rule` (a scope entry through the scope service: guardrails, step-up,
approvals, notification; then the scope join confirms), `accept_selected`
(confirm only the given items) and `reject_rule` (a pending exclusion and the
covered items rejected). Code: `internal/app/easm/review_rules.go`.

## 4b2. Suggestion cards (built, research/117)

`GET /api/v1/easm/suggestions` (`assets:read`, data-scoped, read only) answers
the scope decisions that still need a person, one card each
(`internal/app/easm/suggestions.go`,
`internal/infra/postgres/easm_suggestions_repository.go`):

| Card | What it offers | Never offered |
|---|---|---|
| `addresses_behind_names` | address assets that in-scope names of the caller resolve to (`resolves_to`) and no entry covers, with `resolved_from` (up to 10 in-scope names), the network we hold and `names_count`; `unknown_network_count` counts the offered addresses we know nothing about (shown as "network unknown", never as "not shared") | `shared_addresses` with the reason: `cdn` (the address record says CDN), `provider` (a CDN or cloud provider network), `edge_range` (a published CDN edge range embedded in the code), `many_domains` (names of 3+ registrable domains of the organization resolve to it), `other_network` (its known network is announced by another organization and is not one of the organization's network seeds); addresses a person rejected, set to dependency or monitor only, or sent back to review |
| `confirmed_out_of_scope` | domain, subdomain and public address assets a person confirmed that no active entry covers (confirmations made before a confirmation added its own entry) | private or internal names, wildcards |

`total` is the number of decisions waiting: one per address group with
waiting addresses, one per other card, plus one per suggested rule about names and one for the names no rule groups (address rules
belong to the addresses card). It is the Review tab and sidebar badge
(`GET /easm/suggestions?view=count`, seeded by the session bootstrap as
`badges.easm_review`). The web console shows the cards in the Decide panel
(`web/src/features/attack-surface/components/easm-decide-panel.tsx`) on the
Review tab and, with "Not now", at the top of the overview; the row list
is behind "Show all items".
A card holds at most 200 items (`truncated` says more exist). Accepting one
is an ordinary `POST /scope/targets/bulk` with its items (exact `ip_address`
or `domain` entries: scope write permission, step-up, approvals, audit, one
admin notice); `can_add` tells the caller whether it may. A name never
lends its address authority (dangling DNS, shared hosting and released cloud
addresses would make a scan probe a third party): an address is added
automatically only on evidence the organization itself established.

**Address setting** (`address_auto_add` in the scope settings, research/425):
`auto_strong` (default), `ask` or `never` (no address card). In
`auto_strong` the controller `easm-address-auto-add`
(`internal/app/easm/address_autoadd.go`, every 30 minutes, attack surface
module on) adds, for each tenant with an AS network seed, the addresses of the
card in the ownership band `high` (an anchor from the organization's own
network seed plus another anchor or a corroborator, no blocker; never a
shared, CDN, hosting or provider address). Two or more such addresses in one
prefix the organization's own AS announces become one `cidr` entry for that
prefix (the narrowest one the platform guardrails accept, never a computed
supernet); the others are exact `ip_address` entries. Entries go through the
scope service as the automatic actor (`scope.Actor{Automatic: true}`, origin
`auto_address`): the organization's approval policy applies as to a person's
add (an entry waits for its approvers when approvals are required), and the
guardrails, deny list and signer ledger apply per item; each entry is audited
(`scope_target.created`, metadata `origin`, `status`, `resolved_from`,
`evidence`) and the administrators are told. Under the Strict scan approval
mode the mode in force is `ask` (`address_auto_add_effective`). Each pattern
is written at most once per tenant (`easm_address_auto_adds`): removing the
entry, or the prefix an address fell in, undoes it for good. With no network
seed nothing is ever added.

Each offered or already-checked address carries `ownership` (band
`high`/`medium`/`low`/`unknown`, a score that only orders, and the signals
with their parameters), computed by `pkg/domain/addrowner` from the rows the
card already reads; the card lists addresses strongest first and counts them
in `bands`. Rules and threats: RFC-054 §21. It authorizes nothing.

**Groups and bulk decisions** (research/425 §5.4-5.5,
`internal/app/easm/suggestion_groups.go`, `address_decisions.go`). The
addresses card carries `groups`: every offered, already-checked and shared
address in exactly one group, keyed `<kind>:<network>`: `own_prefix` (inside
the organization's own announced prefix the guardrails accept; `range` offers
that prefix as one `cidr` entry, never a computed supernet), `own_network`
(a seeded network), `network` (a known AS or holder that is not seeded),
`block` (no network data; the /24 or /48, for reading only, never an entry),
`other_network` (shared: another organization announces it), `declined`,
`provider` and `shared_hosting`. A group carries its addresses, `waiting` and
`checked` counts, up to 10 in-scope names behind it, the ownership signals with
how many addresses carry each (`evidence`), and `ask_network` when "is this
network yours?" may be answered (`network`, `other_network`). `total` counts
one decision per group with waiting addresses (plus the other cards and name
rules), so the badge no longer reads 1 for 25 addresses.

| Route | Gate | What it does |
|---|---|---|
| `POST /easm/suggestions/addresses/add` | `attack_surface:scope:write` | adds the selection (`addresses`, whole `groups` by key, or `all_waiting`: every waiting address, also past the card's list) and own ranges as scope entries in one decision (origin `confirmed_asset`, the person as actor: guardrails, deny list, step-up, the approval policy, the signer ledger). Chosen addresses next to each other become the exact cover of CIDR blocks: a block is used only when every address in it was chosen, so a range never reaches an address nobody chose. Third-party (shared, provider, declined) addresses join only with `include_shared`, each as its own exact entry, never merged into a range |
| `POST /easm/suggestions/addresses/reject` | `assets:write` | attribution `rejected` for the selection (same shape; data scope applies) |
| `POST /easm/suggestions/addresses/lookup` | `assets:write` | makes the network lookup (`lookup.asn`) of the selection's addresses whose network is still unknown due now (coverage ledger, tenant-scoped; a pair already queued is left alone). A sensor runs it: the platform looks nothing up |
| `POST /easm/suggestions/networks/ours` | `attack_surface:scope:write` + access to all assets (403 `NETWORK_NEEDS_FULL_ACCESS`) + step-up | the group's AS (or holder name) becomes a network seed; with `address_auto_add` the addresses it makes strong are added at once through the approval policy |
| `POST /easm/suggestions/networks/not-ours` | `assets:write` + access to all assets (403 `NETWORK_NEEDS_FULL_ACCESS`) | records the network in `easm_declined_networks` and rejects the group's addresses; its addresses are classified `declined` from then on and the question is not asked again |
| `DELETE /easm/suggestions/declined-networks/{id}` | `assets:write` + access to all assets | undoes a "not ours" network answer |

The server never trusts the posted list: it rebuilds the caller's own card
(tenant from the session, the caller's data scope) and refuses the whole
request (`400 DECISION_NOT_PENDING`, nothing written) when any address or
range is not on it: another tenant's address, one outside the caller's data
scope, one already covered, a computed block, a prefix the guardrails refuse.
A shared, CDN or provider address in a selection without `include_shared` is
`400 DECISION_SHARED`. At most 2000 addresses per decision, written to the
scope service in chunks of 200. Each decision writes one audit event listing its items
(`easm_address_decision.added` / `.rejected`, `easm_declined_network.added` /
`.deleted`, or `easm_network_seed.added` with `via=decisions_card`), and each
entry it adds is audited as `scope_target.created`. Every decision is
reversible: remove the entries, undo the rejection (state `automatic`),
remove the seed, or remove the declined network. Rate limits are those of
other scope writes. With approvals on, each added entry is pending for the
named approvers (one administrator notice per decision); there is no
batch approval yet.

**Where an address's network data comes from.** Only from what a sensor
reports in CTIS (`asn`, `asn_org`, `hostname` on the address asset): the
`lookup.asn` stage of a discovery run, and the asset coverage loop, which
plans `lookup.asn` for every address asset each week. An address created
from DNS resolution carries none until then. The coverage loop's passive
dispatch admits a bare public address that one of the organization's names
in scope resolves to, even when no scope entry covers it (RFC-071 §6,
`internal/app/easm/passive_address.go`): before that rule, an address with
no network data was held by the unknown-network guardrail, so its lookup was
refused (`no_entry`) and the Decisions card showed "Network unknown" for good.

**Where the lookup stands.** An address whose network is still unknown
carries `lookup` on the card, read from the coverage ledger pair
(`asset_coverage`, capability `lookup.asn`): `pending` (no pair yet, due or
queued: a sensor will look it up), `failed` (failed, blocked, paused or not
applicable, with the ledger's `reason`) or `not_found` (the lookup ran and no
routing data holds the address). A failure whose data source did not answer
(the sensor's `source_unavailable` outcome, or the `asn` tool's "routing
dataset" fetch error of older sensors) has reason `source_unavailable`: the
source's outage, retried later, not a tool fault. The console says "Network
lookup failed" (with "(source unavailable)" for that reason) only for
`failed`, with a retry (`POST /easm/suggestions/addresses/lookup`). The card's
`summary` counts the addresses behind in-scope names that an automatic entry
already covers (`auto_added`, from `easm_address_auto_adds`), the third-party
ones (`third_party`), the checked ones, the ones that need a person
(`need_you`), and the waiting ones whose lookup is still running or failed.

**Shared mail and SaaS providers.** The address classifier's dataset holds the
Microsoft 365 Exchange front ends (the endpoint list's Exchange service area:
Exchange Online, autodiscover, inbound and outbound mail protection) as
`cloud_shared` ranges, and the network-holder names and host suffixes of the
major shared mail and SaaS providers. The addresses `mail.*` and
`autodiscover.*` names resolve to there are third-party: never offered, never
added automatically, passive checks only, and names served by them are capped
to web ports by the active gate, with or without network data.

## 4b3. Inventory triage (built, research/124)

Discovered assets are triaged after the fact, in the inventory, in bulk
(RFC-054 §15). The active-scan gate stays the only authority on what a
scan may reach.

**Filters on `GET /assets`** (all pinned to the asset's tenant, inside the
caller's data scope like every list filter):

| Param | Meaning | Implementation |
|---|---|---|
| `scope_status` | `in_scope` (an active, unexpired entry covers it), `not_covered` (no entry covers it; whether scans still reach it is the organization's unclassified-scans setting), `excluded` (an active, approved exclusion matches, or the organization marked it not its own), `internal` (a private or internal name, or a type the internet scope does not govern) | `postgres.assetScopeStatusSQL`, the same match as the coverage count |
| `discovered_by` | attribution rules behind the asset | `easm_evidence.rule` |
| `discovery_technique` | `cert_transparency`, a scanner name, … | `easm_evidence.technique` |
| `min_confidence`, `max_confidence` | attribution confidence (no record counts as 100) | `asset_attributions.confidence` |
| `first_seen_after` | added to the inventory since | `assets.created_at` |
| `with_triage=true` | each row gets `triage`: attribution state and confidence, what an active scan would do now (`scan_allowed`, `scan_blocked_by`, `scan_refusal_code`), and whether a scope entry covers it (`scope_status`: `in_scope`, `not_covered`, `excluded`, `internal`) | `easm.ActiveGate` for the page (one scope authority load and one batch per page); a failed read leaves `triage` out |

The `scope_status` filter is a filter, computed in SQL. A row's
`triage.scan_allowed` is the gate's own answer, so a badge never disagrees
with a scan. A row's `triage.scope_status` comes from the scope authority the
gate matches against (`ActiveGate.ScopeStatuses`, the same rule as the asset
page's `ScopeOfAsset`), and an active exclusion makes it `excluded`. The two
are separate answers: with the unclassified-scans setting on (`low_impact`
by default, `full`), a scan may reach an asset no entry covers, so
`scan_allowed` is never read as coverage. The inventory's scope chip says
"In scope" only for `in_scope`, "Not in scope" for `not_covered` (the tooltip
says whether scans still reach it), "Excluded" and "Internal"; a test
(`asset_triage_scope_test.go`) holds `scan_allowed` equal to the dispatch
gate's decision for the same asset and scope set.

**Mark out of scope in bulk:**

- `POST /scope/exclusions/bulk/preview` (`attack_surface:scope:read`):
  - up to 200 candidate exclusions;
  - for each, how many of the caller's visible inventory assets it would match, up to ten names, or why it would be refused;
  - nothing is written.
- `POST /scope/exclusions/bulk` (`attack_surface:scope:write`):
  - each item is an ordinary `CreateExclusion` (pattern validation, duplicates, the Strict approval rule, the signer ledger), audited per exclusion;
  - kinds: domain, subdomain, address, range, CIDR, URL and repository;
  - results are created, exists or refused, with the exclusion's status: only `active` is in effect. While an added one waits, `approval` counts the members who can approve it ([spec](../specs/out-of-scope-waiting.md)).
- **Undo** is the existing `POST /scope/exclusions/bulk/delete`. It needs a recent re-authentication because removing an exclusion widens scope.
- **"Not ours"** stays `POST /easm/candidates/decisions` with `rejected`. Its undo is the same route with `state: "automatic"`:
  - the person's decision is forgotten and the tombstone goes;
  - the record gets what its evidence says through `SaveAutomatic`, or is removed when there is no evidence;
  - the CT and DNS-check exposures the rejection resolved stay resolved (the next sweeps raise what is still true);
  - findings the scope effects reconciler closed as `out_of_scope` reopen to the status they had (`internal/app/scope/effects.go`, kicked by `DecisionEffects`).

## 4c. Alerts (built, P0-7)

EASM exposures reach the notification outbox (decision E4). The CT monitor, the DNS checks and takeover confirmation write
exposures through `postgres.EASMExposureWriter`; the DNS checks' reopen goes
through `EASMDNSRepository.ReopenAuto`. Both enqueue in **the same
transaction** as the exposure write, and only for rows that were **inserted**
(`xmax = 0` on the upsert) or **reopened** by the check. A re-sighting
announces nothing, with two exceptions. An expiring domain or certificate is
announced once more, as **due soon**, when it becomes high 7 days before its date
([below](#the-second-alert-of-an-expiry)). And an **active** exposure that was not
seen for longer than the tenant's alert fingerprint lifetime
(`reappear_after_days` in the EASM settings, 7..365, default 30) and is seen
again goes out as **reappeared**, so a host that disappears and returns
alerts again. The prior `last_seen_at` is read in the same transaction before
the upsert moves it, per tenant. Resolved or accepted exposures stay quiet.
A rollback leaves neither row.

| Exposure | Alert |
|---|---|
| Asset rejected ("Not ours") or deleted | never |
| Medium or higher on an approved asset (confirmed, dependency, or no record) | `new_exposure` now, one per exposure (`aggregate_type` `exposure`, URL `/exposures/{id}`) |
| Low or info; asset `needs_review`/`candidate` (labeled `unverified`) or `monitor_only`; exposure linked to no asset (`unlinked`) | the tenant's daily digest |
| Immediate alerts past 30 per tenant per rolling hour | the digest, counted as `throttled` |

The **digest** is one `notification_outbox` row per tenant and day
(`aggregate_type` `easm_digest`, due at 08:00 UTC, unique while pending:
`uq_notification_outbox_easm_digest`, migration `001014`). Each digest-class
exposure updates it: exact count, counts by severity and by attribution
label, up to 25 named items, the highest severity. The count is of every
exposure, however many one run reports (they are read in batches of 5,000 in
the same transaction). It goes out as
`new_exposure` like the immediate alerts, so integrations that receive
`new_exposure` (a default-enabled type) get EASM alerts with no setup, and
their severity filter applies.

Payload metadata: `channel` `easm`, `exposure_id`, `event_type`, `severity`,
`source` (`cert_transparency`, `easm_dns`, `domain_registration`), `attribution` (state or label),
`reason` (`new`/`reopened`/`reappeared`/`due_soon`), `asset_id`/`asset_name`, `fingerprint`.

#### The second alert of an expiry

Thirty days before the date is early enough to be forgotten, so an open
`domain_expiring` or `certificate_expiring` exposure (active or in progress) is
announced again when its severity steps to high ("7 days or less left: ..."). It
follows the table above. It is not sent when a person set the severity, when the
exposure was already high when it was found, or within 35 days of the last one.
The exposure's history gets an entry in the same transaction; that entry is also
how the alerter knows. A certificate exposure from a scan takes the severity of
the latest scan (`exposurebridge.refreshExpirySeverity`). Code:
`easmalert.DueSoon`, `EASMAlerter.AnnounceDueSoonInTx`.

**Tenant isolation.** The alerter loads exposures with the tenant id in the
query, so ids of another tenant announce nothing; the throttle counter
(`easm_alert_throttle`) and the digest are per tenant. The throttle row is
locked for the transaction, which serializes one tenant's alert writes.
Policy: `pkg/domain/easmalert`; tests: `internal/infra/postgres/easm_alert_db_test.go`.

## 4d. Verified domains (built, P0-10)

A tenant member with `scope:write` verifies a domain with the DNS TXT flow
(`/api/v1/easm/verified-domains`; how-to:
[verify-a-domain-for-easm.md](../how-to/verify-a-domain-for-easm.md)). Each
`verified_domains` row has a `purpose` (migration `001081`, decision
E6):

| Purpose | Set up by | EASM (verified root, gate, CT) | SSO JIT and SCIM admission |
|---|---|---|---|
| `easm` | the organization (tenant route) | yes | **no** |
| `sso` | a platform administrator (admin console); every row from before 001081 | yes | yes |

`domainverify.Service.IsVerifiedDomain` (the SSO and SCIM gate) answers true
only for a verified `sso` row. An administrator adding a domain the
organization already verified for EASM turns that row into `sso`, keeping
its token and verification. The tenant routes can list every row but
re-check or delete only `easm` rows (others answer 404). Checks are limited to
10 per organization per hour (Redis across replicas, in-process window on a
Redis error), and every change is audited high. Rows are per tenant, so two
organizations may verify the same domain and neither learns of the other.
The 12-hour re-check marks a lost record `failed`, and names under it stop
auto-confirming.
## 4e. Settings and run-now (built, P0-11)

These are their own route groups (`/api/v1/easm/settings`,
`/api/v1/easm/sweeps`), registered beside `/api/v1/easm` and gated by the
`attack_surface` module with their own permissions:

| Route | Permission | What |
|---|---|---|
| `GET /api/v1/easm/settings` | `settings:read` | switches, intervals (effective, floor 6 h, max 168 h), what the platform runs, last CT run, last DNS check, when run-now is allowed again |
| `PUT /api/v1/easm/settings` | `settings:write` | `ct_enabled`, `dns_checks_enabled`, `ct_interval_hours`, `dns_interval_hours` (0 = platform default, else 6 to 168; 1 → 400). Audited high (`easm_settings.updated`) |
| `POST /api/v1/easm/sweeps` | `attack_surface:scope:write` | runs CT, then the DNS checks, for the caller's tenant in the background (202); at most once per 15 minutes per tenant across replicas (429 with `Retry-After`). Audited (`easm_sweep.requested`) |

The settings live in the tenant settings section `easm` (`tenant.EASMSettings`,
written with the section compare-and-swap). The zero value is the default:
CT and DNS checks on at the platform cadence (decisions E3, E8). Turning CT off
is the per-tenant opt-out from sending domain names to crt.sh and Cert
Spotter.

Enforcement sits in the services, so every path honors it: the CT and DNS
controllers, the CT follow-up, run-now and seed sweeps. `certmonitor` and
`easmdns` read the tenant's settings at the start of each tenant run; an
unreadable setting skips the tenant (fail closed: an opted-out tenant's
names are never sent on a database error). A tenant interval becomes the
re-check window (interval minus 30 minutes), and the controllers now **tick
hourly**: `CERT_MONITOR_INTERVAL` and `EASM_DNS_CHECK_INTERVAL` are the
platform default interval, and a name is queried only once its window has
passed.

**Run-now limit:** a controller lease `easm_run_now:<tenant>` taken for 15
minutes and never released, so it expires on its own; a lease error refuses
(fail closed). **Seed sweep:** creating a seed with discovery on starts the
same sweep for that tenant without the run-now limit, so its first CT results
and DNS checks arrive within minutes. The services' own per-tenant locks keep
two sweeps from overlapping. Background sweeps are bounded to 30 minutes.

Web: the **Monitoring** card on `/attack-surface` shows the last runs, the
switches with a privacy note for CT, the cadence, and **Run now** (disabled
inside the 15-minute window). How-to:
[easm-monitoring-settings.md](../how-to/easm-monitoring-settings.md).
## 4m. Active subdomain enumeration (built)

Passive sources (certificate transparency, `discover.subdomains`) miss names
that never had a public certificate or a passive-DNS record, such as
`reports-uat.example.com` or `campus-web.example.com`. Coverage therefore also
runs `enumerate.subdomains` weekly on every `domain` asset under a scope
entry: `dnsx-enum` queries DNS for `<label>.<root>` over the platform's small
label pack plus the labels learned from the organization's own names, and
keeps only the names that resolve, after wildcard filtering. Found names
enter the inventory as `subdomain` assets with attribution like any other
discovered name. They never widen scope by themselves.

A new root (a `domain` asset whose enumeration never succeeded, for example
one added by a new scope entry or an acquisition) is first enumerated once
at deep depth: the medium label pack (`wordlists-m`) with the same learned
labels and permutations. After that pass it returns to the weekly standard
pass. A deep pass that fails three times in a row falls back to standard.
Details in [asset-coverage.md](asset-coverage.md) ("Deep onboarding of new
roots").

Wiring, gates and the `content_missing` pause are described in
[asset-coverage.md](asset-coverage.md) ("Subdomain enumeration"); the packs
in [wordlists.md](wordlists.md). The API installs built-in `wordlists-s` and
`wordlists-m` packs on start; enumeration coverage pauses only when no stable
`wordlists-s` is left (revoked and none imported).

## 4o. Posture score (built)

A grade from A to F for the external surface of the organization and of
each root domain, with each category's deduction (vulnerabilities,
hijackable subdomains, exposed services, cloud storage, misconfiguration,
suspicious activity), the fix plan to the next grade and the risk reduction
by asset criticality. Precomputed per asset into `easm_posture_assets` on
each organization's schedule (default every 6 hours) or by Recalculate now;
every read sums the facts of the assets the reader may see. Formula, routes,
isolation and threat model: [easm-posture.md](easm-posture.md). Dashboard
metric `surface.posture`; card on the Attack surface overview; page
`/attack-surface/posture`.

## 4n. Technologies view (built)

Attack surface > Technologies lists what the organization's assets run, one
row per technology and version (`nginx 1.18.0` and `nginx 1.25.3` are two
rows; a version no tool could tell is its own "unknown" row). Each row shows
the vendor, the category, how many assets run it, the CVEs the corpus knows
for that version (count, the highest scored CVE and its CVSS), a KEV or
public-exploit badge and the open emerging-threat alerts about those CVEs.
The asset count opens the inventory filtered to that exact version
(`/assets?technology=<key>&technology_version=<version>`, an empty
`technology_version` selecting the unknown version).

- **API:** `GET /api/v1/attack-surface/technologies` and `/stats`, on the list
  query contract (`technologies` registry, `pkg/domain/technology`), gated by
  `assets:read` and the attack-surface module. Filters: `name`, `version`,
  `version_known`, `category`, `source` (the detecting tool), `vendor`,
  `asset_id`, `has_cves`, `kev`, `first_seen`, `last_seen`, plus search; sort
  keys include `asset_count`, `cve_count`, `top_cvss` and `active_alerts`.
- **Data scope:** the filter, the tenant and the caller's data scope apply to
  each asset row before rows are grouped, so a version only appears when a
  visible asset runs it, and its asset count, CVE figures and alert count
  include visible assets only.
- **CVE figures:** a technology is joined to the software version its own
  detection was matched to (`asset_software`, source `technology`, on the same
  asset, product named like the technology or aliased to its name). The CVEs
  are that version's `software_version_vulns` (rejected CVEs left out); KEV
  from the known-exploited catalog; a public exploit from the global
  vulnerability catalog. These are the same matches the vulnerability
  matcher turns into findings; a technology the matcher does not treat as
  software (CDN, hosting, a security header) has none.
- **Vendor and CPE:** `asset_technologies.vendor` and `cpe` hold what the
  detecting tool reported in a CPE 2.3 name (migration
  `20261030200208_asset_technologies_vendor_cpe`); without one, the matched
  software product's vendor is shown. No backfill: rows fill as probes report.
- **Relevance:** this is the tenant's technology profile seen from the
  inventory side; alerts and CVE figures follow the tenant's own matches, and
  nothing about the inventory leaves the platform.

Key files: `pkg/domain/technology/`, `internal/app/technology/`,
`internal/infra/postgres/technology_read_repository.go`,
`internal/infra/http/handler/technology_handler.go`,
`web/src/features/attack-surface/components/easm-technologies.tsx`.

## 4o. Discovery management (built)

Attack surface > Discovery shows the organization's coverage work in four
stages, with a Run button per stage, Run all and Abort all, and exports it as
CSV. It is a view of the coverage ledger ([asset coverage](asset-coverage.md),
RFC-093) and adds no scheduler.

| Stage | Capabilities (coverage policy) |
|---|---|
| Asset discovery (`asset_discovery`) | `discover.subdomains`, `enumerate.subdomains` (`discover.hosts` when a rule plans it) |
| Exposure scan (`exposure_scan`) | `scan.ports`, `vuln.templates` (`check.takeover`) |
| Validation & scoping (`validation_scoping`) | `resolve.dns`, `lookup.rdap`, `lookup.asn`: the facts attribution and scope decisions read |
| Technology discovery (`technology_discovery`) | `probe.http` (`crawl.web`, `capture.screenshot`): the HTTP probe reports each service's technologies; screenshots only while the organization turned them on |

The mapping is one table in `pkg/domain/coverage/discovery_stage.go`: the capability
taxonomy's phases do not separate the four stages (`resolve.dns` and
`scan.ports` are both discovery-phase acts). A test fails when a capability
the planner runs has no stage, or when an entry's catalog phase does not fit
its stage. Platform checks (`dns.email`, `dns.dangling`) run on the
attack-surface sweep's schedule (section 4e, with its own run-now) and are not
in the discovery stages.

Per stage: status (`running` when a coverage run of one of its capabilities is
active; `paused` with the reason when automatic coverage is off, `coverage_off`,
or its pairs are paused for a readiness reason such as `tool_missing` or
`not_claimed`; `failed` when the latest run of one of them failed, timed out or
was blocked; else `idle`), the last run time, progress (tasks done of the
active runs, else covered of the applicable pairs) and, per capability, the
ledger counts (pairs, covered, due now, queued, failed, blocked, paused) and
the latest run. The page shows when it was read, reloads on focus and after every action, and has a Refresh button (no polling).

- **Run** (one stage) moves the due time of the stage's `covered`, `due` and
  `failed` pairs to now minus the batch wait of the capability, so the next
  coverage pass (every `ASSET_COVERAGE_INTERVAL`, one replica at a time)
  starts the batch at once. Nothing else changes: queued, blocked, paused and
  not applicable pairs are left alone (readiness pauses, not-claimed holds
  and gate refusals still hold), and the pass plans through `StartCoverage`
  and the full dispatch gate (scope entries, tiers, exclusions, windows, the
  deny list), within the tenant's daily budget, one active run per capability
  and the batch size. Run never calls the planner itself: the loop is
  exclusive across replicas and a request-time pass would race it. Refused
  with 409 while the coverage loop is off on the server
  (`DISCOVERY_LOOP_OFF`), while the organization's automatic coverage is off
  (`DISCOVERY_COVERAGE_OFF`; a switch that cannot be read is off) or when
  today's budget is spent (`DISCOVERY_BUDGET_SPENT`). At most once a minute
  per tenant and stage across replicas (a `controller_leases` row named after
  the tenant and stage): 429 `DISCOVERY_RUN_TOO_SOON` with `Retry-After`.
- **Run all** runs every stage; a stage run within the minute is skipped and
  listed, and the call is refused (429) only when every stage is.
- **Abort all** cancels the tenant's unfinished runs of managed coverage scans
  (`managed_by = coverage`) through the run cancel (sensors told to stop, one
  audit entry per run); a person's scan runs are never touched. The next pass
  settles the canceled pairs as for any canceled run (failed, platform side,
  with the back-off), so they are not restarted at once; automatic coverage
  keeps its schedule (turn it off in the scope settings to stop it).
- **Auto-validation metric.** "N assets in the last auto-validation" on
  Validation & scoping counts the assets whose automatic attribution (no
  person decided it, `decided_at IS NULL`) was written between the start of
  the latest Validation & scoping run and 15 minutes after it ended (now while
  it runs). No record of an attribution pass exists, so this window is the
  definition.

| Route | Gate | Notes |
|---|---|---|
| `GET /api/v1/attack-surface/discovery` | `scans:read` | the discovery stages |
| `GET /api/v1/attack-surface/discovery/export` | `scans:read` | CSV, one row per stage and capability, formula cells neutralized |
| `POST /api/v1/attack-surface/discovery/stages/{stage}/run` | `scans:write` + `scans:execute` (the scan trigger's) | 202; audited `easm_discovery.run` |
| `POST /api/v1/attack-surface/discovery/run` | `scans:write` + `scans:execute` | 202; audited `easm_discovery.run` |
| `POST /api/v1/attack-surface/discovery/cancel` | `scans:write` (the run cancel's) | audited `easm_discovery.aborted` (high) |

All five sit behind the attack-surface module and need an **unrestricted data
scope** (owner, administrator, or a role with full data access): the figures
count every asset of the organization and Run and Abort act on all of them,
so a member limited to some assets gets 403 `DISCOVERY_FULL_DATA_REQUIRED`
rather than organization totals. The tenant is the principal's; every query
filters the ledger, scans, runs, tasks and attributions on it, and a limiter
key always names the tenant.

Key files: `pkg/domain/coverage/discovery_stage.go`, `internal/app/coverage/discovery.go`,
`internal/infra/postgres/asset_coverage_discovery.go`,
`internal/infra/http/handler/easm_discovery_handler.go`,
`web/src/features/attack-surface/components/easm-discovery.tsx`.

## 4h. Port and service results (built, P0-6)

A port scanner (naabu, nmap, masscan, rustscan) reports an IP address with
the ports it found open (`technical.ip_address.ports`). Ingest
(`internal/app/ingest/ports.go`) now:

1. adds an `open_port` asset `<ip>:<port>` (stored as `service` /
   `open_port`, properties `host`, `port`, `protocol`, `service`, `version`,
   `discovery_tool`) for every open port before the assets are processed, so
   it gets the same exclusions, attribution (E7: typed when the address was a
   command target, otherwise `needs_review`) and scope rules as any reported
   asset. The port list is hostile input: ports outside 1..65535, non-open
   states, duplicates and non-address values are dropped; at most 1 000 ports
   per address and 10 000 per report;
2. links the address to each port with `exposes`, and a host name the
   scanner reported to the address with `resolves_to` when the tenant already
   has that name as a domain or subdomain (a report never creates the name);
3. lets the exposure bridge project each port to `port_open` (and services
   to `service_detected`). New recon exposures are announced through the
   outbox in the same transaction (`AnnouncingExposureRepository`, §4c);
4. for a report that may change the address (RFC-040 §5.3), records the
   ports as its source's observation of the address's `open_ports` set
   (RFC-069 §13, [asset-attribute-reconciliation.md](./asset-attribute-reconciliation.md)).
   A port closes only when the port scan that found it scans the same range
   of the address again without it (an explicit port list or `full` covers
   those ports; a top-N or default scan covers only what the same setting
   found), and no other trusted source still reports it within its TTL:
   status `inactive`, a `disappeared` history entry (metadata
   `port_closed`) and the `port_open`/`service_detected` exposures resolved,
   in the reconciliation transaction. A port reported again is set active
   with a `recovered` entry (metadata `port_opened`) and its exposure
   reactivated (a reactivation is not announced again). Limits: a scan that
   finds no open port reports no address, so "all ports closed" is not
   detected.
### Ports of a name

The ports a scan of a host name finds are stored on the addresses they were
found on (`<address>:<port>`), so a domain or subdomain reads them through
its relations: name `resolves_to` address `exposes` open port.
`GET /api/v1/assets/{id}/resolved-ports` (`assets:read`) lists the live open
ports of the live addresses a domain or subdomain resolves to, by address
then port, with the service, product and version a scanner identified and the
last seen time (at most 200 rows, `truncated` beyond). The name must be in the
caller's data scope (the route guard answers 404 otherwise); every address
and port is filtered by the caller's data scope as well, and the ones left out
are only counted (`hidden_count`). Every join is bound to the tenant. Other
asset types answer an empty list. The asset page shows them in a "Ports on
resolved addresses" section, read through the asset view
([page-views.md](./page-views.md)).

## 4o. Discovery lineage (built)

The asset page and the asset sheet show "How we found this": the asset's
discovery source and tool (`assets.discovery_source`, `discovery_tool`), when
it was first found and its attribution confidence, then the chain from the
asset's story ([exploration.md](exploration.md)): the scope entry, the parent
assets from the root down to the asset, the run that derived it, the upload
that created it and the latest run that scanned it. The reasons behind the
confidence (`easm_evidence`) stay in the Ownership and scope section above it;
both read the same `GET /api/v1/assets/{id}/attribution` response.

`GET /api/v1/assets/{id}/lineage` (`assets:read`, the asset detail's
permission) returns the asset (depth 0) and its ancestors, one parent per hop,
found by a recursive query bounded at 5 ancestors (`truncated` is set when the
chain goes on). The parent of an asset is, in order: its `parent_id`; else the
source of a `contains` edge pointing at it (a CTIS `subdomain_of` is stored
this way, parent first); else of an `exposes` edge (the address or host of a
port); else of a `serves_certificate` edge (the endpoint of a certificate);
else of a `resolves_to` edge (a name of an address). Ties go to the oldest
edge. Each node carries `via`, the edge kind that leads from it to the node
below, and its own discovery source, tool, discovery time and first-seen time.

Security:

- The asset must be one the caller may see: another tenant's asset, or one
  outside the caller's data scope, answers 404 (route guard and service
  check).
- Every hop of the recursive query is bound to the tenant (`assets` and
  `asset_relationships` on `tenant_id`), so an edge or `parent_id` pointing at
  another tenant's asset is never followed, even if one were stored (the
  schema's tenant-bound foreign keys already refuse it).
- An asset already on the path is never visited again (cycle guard), and a
  soft-deleted parent ends the chain.
- Every ancestor is checked against the caller's data scope in the same query
  (`filterspec.ScopeSQL`, so assets hidden from the caller, such as private
  program assets, count as outside it). An ancestor outside it comes back as
  `{"hidden": true}` with its depth and `via` only: the database returns no
  name, id, type or discovery field for it, and the domain layer
  (`asset.BuildLineage`) strips them again. The page shows it as "Hidden
  asset", without a link. Visible ancestors above it are still shown.

The asset view primes the lineage with the page's other parts
([page-views.md](./page-views.md)).

Key files: `pkg/domain/asset/lineage.go`,
`internal/infra/postgres/asset_lineage_repository.go`,
`internal/app/asset/lineage.go`,
`internal/infra/http/handler/asset_lineage_handler.go`,
`web/src/features/assets/components/asset-lineage-section.tsx`. Tests:
`internal/infra/http/routes/asset_lineage_db_test.go` (chain, redaction, cycle,
depth cap, cross-tenant edge, 404s), `web/e2e/specs/53-asset-discovery-lineage.spec.ts`.

## 4g. Honest numbers (built, P0-13)

- `GET /easm/summary`, the change feed and
  `exposures?on_surface=true` share one definition of what is counted: every
  exposure type something writes today, on attributed assets
  ([exposure taxonomy](exposure-taxonomy.md#what-the-attack-surface-counts)).
  Open exposures on assets waiting for review are reported apart
  (`exposures.waiting_review`).
- The web labels every exposure type the API declares
  (`exposure-types-sync.test.ts` reads `pkg/domain/exposure/value_objects.go`).
- CT: a name seen only as a wildcard (`*.dev.example.com`) is not a
  discovered subdomain: it names no host and was counted with no asset.
  Certificate expiry is still reported for it.
- Seeds: a `root_domain` under one of the tenant's root-domain seeds is
  refused (it adds nothing).
- Certificates page: the client-side Validity filter was never applied by the
  inventory page and is removed; each row shows its expiry, and expiring or
  expired certificates are listed on Exposures.
## 4l. Lookalike domains (built)

Design: [RFC-083](../rfcs/RFC-083-lookalike-domains.md). Attack surface ›
**Lookalikes** watches the organization's own roots (an active permanent
domain scope entry or a verified domain; at most 20) for registered
lookalikes: candidates are generated locally (typos, keyboard neighbours,
hyphens, bit flips, homoglyphs incl. IDN, other TLDs; default 300 per root)
and checked passively only (decision O5): NS/A/AAAA/MX through the platform
resolver; no candidate host is contacted. The crt.sh certificate count is not
asked through the platform sensors' CT lookups yet (the platform makes no CT
request itself), so candidates carry no certificate count for now.
A registered candidate becomes a `lookalike_domain` exposure (medium with
mail servers, or addresses plus a certificate; low otherwise) through the
EASM alert writer; a lapsed one is resolved. Triage: accept (ours or benign),
false positive (not a threat), resolve (taken down). Controller
`easm-lookalikes` (hourly; registered names daily, others weekly, bounded per
tenant). Routes: `/api/v1/easm/lookalikes/watches` (scope permissions,
audited). The organization can turn the crt.sh queries off
(`lookalike_ct_enabled` on `/api/v1/easm/settings`; fail closed). Today the
platform has no certificate counter wired (it makes no crt.sh request itself),
so the setting is stored and read but changes nothing, and the console shows
no switch for it until a sensor can carry the lookups.

```mermaid
sequenceDiagram
  autonumber
  actor U as Scope writer
  box API, passive only
  participant H as POST /api/v1/easm/lookalikes/watches
  participant L as easm.LookalikeService
  participant DB as Postgres, tenant-scoped
  participant X as EASM exposure writer
  end
  participant R as dnsprobe resolver
  box Internet
  participant C as crt.sh via httpsec
  end
  U->>H: domain, techniques, max (scope:write)
  H->>L: CreateWatch(tenant from principal)
  L->>DB: OwnsRoot: active permanent domain entry or verified domain
  alt not owned
    L-->>H: ErrNotOwnRoot
  end
  L->>DB: CreateWatch, ReplaceCandidates(lookalike.Generate, 300 default, 1000 max)
  loop controller easm-lookalikes, hourly, module on
    L->>DB: DueCandidates: registered older than 24 h, others older than 7 d, 100 per watch, 300 per tenant
    L->>R: NS
    alt NXDOMAIN and the candidate was registered
      L->>X: ResolveAuto(easm_lookalike, fingerprint)
    else SERVFAIL or error
      L->>L: Unknown, not saved, retried next pass
    else registered
      L->>R: A, AAAA, MX
      L->>C: CountCerts, if lookalike_ct_enabled, 10 per tenant per pass, weekly per candidate
      L->>DB: SaveObservation
      L->>X: BulkUpsert lookalike_domain, medium if MX or A plus certs, else low
    end
  end
```

The fingerprint is tenant, type, source and the candidate domain
(`lookalikeFingerprint`), so the exposure keeps one identity when its link to
the watched root's asset changes. `DeleteWatch` resolves the watch's open
lookalikes ("The domain is no longer watched for lookalikes.").

## 4o. Page monitoring (built)

Design: [RFC-138](../rfcs/RFC-138-web-page-monitoring.md). Attack surface ›
**Page changes** watches URLs of the organization's web services (manual add,
or suggestions: root pages, login and admin pages, JS files from the crawl;
at most 200 watches). JS-only mode (default) keeps the scripts a page loads
(source identity without cache busters and build hashes, inline scripts by
normalized hash, first or third party, integrity attribute) and, for each
first-party script (a derived watch, at most 25 per page), its hash, size and
the URLs found in it; full mode also keeps the masked visible text. Fetches
are the capability `monitor.web_content` (T1) through the coverage dispatch
path (`scan.Service.StartCoverage`: scope and active-scan gates, zone routing,
signed jobs with the explicit URL list), started by the `page-monitoring`
controller (every 10 minutes; at most 100 URLs per tenant and 10 per host per
pass; only with automatic coverage on). Results arrive as the reserved asset
property `web_content` and are normalized and diffed server-side
(`pkg/domain/pagemon`); only a changed content hash stores a snapshot (last 5
per watch) and a change with its diff (kept 180 days). A new third-party
script host on a page is a `third_party_script_added` exposure (high) through
the EASM alert writer, resolved when the page drops the host. Routes:
`/api/v1/easm/page-monitoring` (reads `assets:read` and the watch asset's data
scope; watch changes `scans:write`, audited). `monitor.web_content` is in
the stage catalog (`pkg/domain/stage/catalog.go`) and run by httpx on sensor
v0.37.0 and later; a watch stays `waiting` while the capability is unknown to
the catalog or the dispatch cannot start.

```mermaid
sequenceDiagram
  autonumber
  box API
  participant C as controller page-monitoring, every 10 min
  participant P as pagemon.Service
  participant S as scan.Service.StartCoverage
  participant I as ingest web_content
  participant DB as Postgres, tenant-scoped
  participant X as EASM exposure writer
  end
  box Tenant sensor
  participant H as httpx monitor.web_content
  end
  C->>P: Run(skip tenants without the attack_surface module)
  P->>DB: TenantsWithDueWatches, then CoverageEnabled per tenant
  P->>DB: DueWatches, capPerHost 10 per host, 100 per tenant
  alt capability unknown or dispatch error
    P->>DB: MarkHeld waiting, retry later
  end
  P->>S: CoverageInput(tenant, monitor.web_content, URLs)
  S-->>P: Kept, Refused with code, RunID
  P->>DB: MarkHeld blocked for refused, MarkDispatched for kept
  S->>H: signed job with the explicit URL list
  H->>I: report with web_content items
  I->>P: RecordReport(tenant, tool, items)
  P->>DB: EnabledWatchesByURL: only the tenant's enabled watches
  P->>DB: LatestSnapshot, compare content hash
  alt first fetch
    P->>DB: baseline snapshot, no change
  else hash changed
    P->>DB: snapshot, change and diff, change streak, muted when dynamic
    opt new third-party script host
      P->>X: third_party_script_added high
    end
  end
```

## 4k. Network seeds (built)

Design: [RFC-082](../rfcs/RFC-082-network-seeds.md). Scoping › Scope ›
**Networks** holds AS number and organization-name seeds
(`/api/v1/easm/network-seeds`, scope permissions, audited; at most 50). Adding
or removing one needs access to all assets: it decides which addresses may join the scope
by themselves. An AS
seed is expanded from RIPEstat (through the SSRF-guarded client, one fixed
host) into its holder and announced prefixes; each prefix is checked against
the platform guardrails and offered as a CIDR scope entry through the scope
flow. An organization seed lists the AS numbers registered to the name
(shared cloud/CDN ASes dropped). A seed never authorizes a probe. In the
review queue an address in a seeded network gets the /24 or /48 around it
offered (`network.seeded`). Seeds are refreshed weekly
(`easm-network-seed-refresh`). A CIDR seed is a CIDR scope entry. The
organization can turn RIPEstat lookups off (`network_lookups_enabled` on
`/api/v1/easm/settings`; fail closed when the setting cannot be read).

## 4j. Web evidence and screenshots (built)

Design: [RFC-081](../rfcs/RFC-081-web-evidence-screenshots.md). A sensor
sends captures of a web asset in the reserved asset property `web_evidence`
(URL, final URL, status, title, server, content type, the first 4 KiB of the
response, an optional screenshot). Ingest step 10 validates them
(`pkg/domain/webevidence`: http(s) URLs without credentials, caps, the
snippet masked like finding evidence, images re-encoded to PNG within 1 MiB
and 1920x2400 px) and stores the newest 5 per asset in `asset_web_evidence`;
screenshots go to the tenant's file storage only when the organization turned
on `web_screenshots_enabled` (`/api/v1/easm/settings`, off by default) and
expire after 30 days (`web-evidence-retention`; files of deleted rows are
queued by a trigger). Routes: `GET /api/v1/assets/{id}/web-evidence` and
`.../{evidence_id}/screenshot` (`assets:read`, the asset's data scope, 404
otherwise; the PNG is served sandboxed and nosniff). Web: the **Web
evidence** card on the asset page and the screenshot switch on the
monitoring card. The sensor tool `webshot` (the sensor's `browser` image)
implements the capability `capture.screenshot`, which the platform plans as a
coverage rule on `http_service` every 30 days, and again when the page changes
(title, status, redirect, favicon; at most daily per asset). While the
organization's switch is off the capability is paused with readiness reason
`feature_off` and nothing is dispatched; see
[asset-coverage.md](asset-coverage.md).

## 4p2. Domain registration expiry (built)

An hourly check raises `domain_expiring` and `domain_expired` from the registration
data that `lookup.rdap` jobs stored on the domain assets:
[easm-domain-expiry.md](easm-domain-expiry.md).

## 4i. Typed changes and the weekly digest (built)

Design: [RFC-080](../rfcs/RFC-080-attack-surface-changes-and-digest.md).
`GET /api/v1/easm/changes` (`assets:read`, data-scoped) reads asset state
history, the change timeline and exposure events and gives each change one of
fifteen kinds: `host_added`, `host_returned`, `host_removed`, `port_opened`, `port_closed`,
`cert_changed`, `cert_expiring`, `domain_expiring`, `dns_changed`, `dns_dangling`,
`tech_changed`, `exposure_new`, and the web kinds `web_sensitive_new`,
`web_auth_lost`, `web_param_added_sensitive` (`pkg/domain/easmchange/change.go`). Window at most 31 days (default 7, from a UTC midnight), counts
per kind (`counts=false` leaves them out), keyset pages, groups per UTC day.
Each source is filtered, ordered and limited before the merge; a read stops
after five seconds with a 503. `surface_change_days` holds past days' totals
for the whole organization (written every ten minutes, not for organizations with the module off), used only for a reader
with no data scope and no hidden asset (RFC-080 3.1.1). Only inventory assets on the surface (surface type or
`exposure = public`) count; rejected assets and false positives never do, and
exposures on assets not yet attributed are left out.
Code: `pkg/domain/easmchange`, `postgres.EASMChangeRepository`,
`easm.ChangeService`.

**Weekly digest.** `EASMWeeklyDigestController` ticks hourly; each
organization with the module gets one digest per slot (its weekday, default
Monday, 08:00 UTC; the week before). The slot is claimed by a primary-key
insert into `easm_weekly_digests`, so replicas never double-send; a quiet week
is recorded and silent; an outbox failure releases the claim for the next
tick. The digest is one `attack_surface_digest` outbox event (counts, up to 10
named changes, link to `/attack-surface/changes?from=&to=`) plus an in-app
notification (`attack_surface_digest`) to each active owner and
administrator. Its names and counts cover the inventory without the assets only
private programs list. Settings: `weekly_digest_enabled`, `digest_weekday` on
`/api/v1/easm/settings` (omitted keeps them). Web: Attack surface › Changes,
and the Weekly digest switch on the monitoring card.

## 4f. Review queue reachable, honest counts (built, P0-12)

- **Reachable:** the Attack surface sidebar row carries the section tabs
  Overview (`/attack-surface`) and Review (`/attack-surface/review`). The row
  badge and the Review tab count are the queue's own total for
  `needs_review` + `candidate` (`GET /easm/candidates?states=needs_review,candidate&per_page=1`,
  data-scoped like the queue), so the three numbers always agree. The queue's
  tab is in the URL: `?tab=rejected` opens "Not ours".
- **Honest counts:** the overview "Needs review" counts `needs_review` and
  `candidate` (what the queue lists). `GET /attack-surface/stats` (cards,
  exposed list, trends) and `/attack-surface/external` cover **approved**
  assets only, so a rejected or unreviewed name is never shown as exposed
  surface. Top risks already excluded rejected assets.
- **One definition of internet-facing:** `exposure = public`, on the
  attack-surface pages and the inventory strip alike (the strip used
  `is_internet_accessible`, which CT-promoted names do not set).
- `?attribution=all` is accepted (no filter) next to `approved`,
  `unconfirmed`, `unrecorded` and the states.
- Decision E1 (308 `/attack-surface/external` → filtered `/assets`) waits for
  the inventory's external columns (attribution, last seen, certificate
  expiry, CDN).

## 4m. Edge labels (built)

A CDN or edge address, a SaaS-hosting address and a cloud provider's shared
front end belong to the provider and serve many organizations. The platform
labels them and never refuses to scan them by itself (owner decision
2026-10-30): the organization decides by adding the address to out of scope,
and from then on the dispatch gate leaves it out of every job
(`internal/app/scan/edge_exclusion_dispatch_test.go` pins every path and tool).

```mermaid
flowchart TD
  A["address, its cdn record, its network holder"] --> K{"edgeaddr.Default().Address"}
  K -- "Basis range: published shared front end" --> SFE["class edge, saas_hosting, cloud_shared"]
  K -- "Basis cdn or holder name" --> LBL["labeled edge, treated as dedicated<br/>for exclusions (fail closed)"]
  K -- "provider space, class dedicated" --> DED["not labeled"]
  K -- "no provider" --> OWN["unknown or the organization's"]
  SFE --> C1["suggestions.classifyAddress: shared, never offered"]
  LBL --> C1
  DED --> C2["SharedProvider: never offered on a name's word"]
  OWN --> C3["offered with addrowner band"]
  SFE --> PC["ActiveGate.namePortCaps: names behind it<br/>RefusalWebPortsOnly outside web ports"]
  SFE --> EX{"tenant adds an exclusion?"}
  EX -- yes --> EA["scope.PropagatingAddresses drops it:<br/>exclusion blocks the address, host:port,<br/>URL and range members only"]
  LBL --> EX2{"tenant adds an exclusion?"}
  EX2 -- yes --> EN["scope.AssetExclusionValues: names<br/>resolving to it are excluded too"]
```

- **One classifier:** `pkg/domain/edgeaddr` (published edge ranges, provider
  network names, provider host suffixes; versioned built-in dataset). The
  suggestion cards, review rules and guardrails read the same classifier.
  The ranges are the providers' own published lists, rebuilt by a maintainer
  with `server/scripts/edgeaddr-dataset.py` (the platform never downloads them at
  run time): Amazon CloudFront, Azure Front Door, Cloudflare, Fastly, Gcore,
  bunny.net, Imperva and Sucuri edges (`edge`); Amazon S3 and API Gateway front
  ends and Google's own front ends (`cloud_shared`); AWS Global Accelerator
  (`dedicated`, provider space: never offered on a name's word alone). An
  address inside one of them is never offered on the addresses card, even when
  nothing else is known about its network, and a name resolving to it is
  capped to web ports by the active-scan gate.
- **One click adds strong evidence only:** the addresses card's one-click add
  takes the addresses in the high ownership band (`ownership.band`, an anchor
  the organization set plus more evidence, nothing holding it back); every
  other address is added from its own row after a person reads it.
- **On read, not stored:** `GET /assets` and `GET /assets/{id}` carry
  `edge {class, provider, address?}` computed from the asset's own properties
  (an address: its range, its `cdn` record, its network holder; a name: its own
  suffix or a CNAME target under a provider suffix, else every address it
  resolves to inside a published range; a service: its `cdn` record or CNAME).
  `GET /scope/targets` carries the same label on an address, range or CIDR entry
  wholly inside a published range, and on a name entry under a provider suffix.
  `address` is set only when the asset or entry is itself the provider's
  address: the pattern an exclusion takes. A cloud static address inside a
  provider's network (class `dedicated`) is not labeled.
- **No new request, no new data:** the label is a pure function of data the
  response already holds; it adds no query and no tenant data leaves the
  platform.
- **An exclusion of a shared front end stays on the address** (owner decision
  2026-10-30). An exclusion of an address normally also excludes every name
  that resolves to it (a scan of the name reaches that address:
  `scope.AssetExclusionValues`). For a shared front end it does not: the
  address serves every customer of the provider, and one click on a CDN edge
  must not stop scanning every name the organization serves through that CDN.
  - **Shared front end, precisely:** `edgeaddr.SharedFrontEnd`, an address
    inside a range a provider publishes for a shared front end (class `edge`,
    `saas_hosting` or `cloud_shared`) and inside no published `dedicated`
    range. An address labeled an edge only by its `cdn` record or its network
    holder's name, a cloud static address (class `dedicated`), an unparsable
    or unknown address is treated as dedicated: the exclusion propagates to
    its names (fail closed). The label on an IP asset can therefore say
    "edge" (network holder) while the exclusion still reaches its names; the
    preview below is the authority.
  - **What the exclusion still blocks:** the address itself, its `host:port`
    and URL forms, and the address inside any range target (cut around it),
    on every dispatch path and at the claim re-check
    (`internal/app/scan/edge_exclusion_dispatch_test.go`).
  - **Names behind it** keep dispatching through the edge. A port scan of such
    a name is capped to the web ports (`RefusalWebPortsOnly`, the active-scan
    gate's `namePortCaps`) whatever the scope entries or the unclassified mode
    say: the provider's other ports are not the organization's. A job that
    mixes a range holding the excluded address with such a name may still
    skip the name on sensors that pass the exclusions to naabu
    (`-exclude-hosts`): that only scans less.
  - **Preview:** `POST /scope/exclusions/bulk/preview` answers, for an address,
    range or CIDR, `resolving_names` and `resolving_sample` (the caller's
    visible names that resolve to a dedicated address inside it, within the
    data scope: they are excluded too), for a name or repository
    `other_names` and `other_names_sample` (more visible assets it leaves out
    because they had the name before), and for a shared front end
    `edge {class, provider, address}` with `names_unaffected: true`.

## 4m2. Provider addresses are recorded on the name (built)

An address inside a range a provider publishes for infrastructure many
organizations share (`edgeaddr.SharedFrontEnd`: published-range basis only,
anything in doubt is "may be dedicated") is the provider's, not the
organization's. Mail names, names behind a CDN and SaaS front ends resolve to a
different set of those addresses every day, so the name is the asset and the
addresses are observations on it.

- **Ingest** (`ingest/processor_assets.go` `createDNSResolvesToRelationships`):
  such an address seen only as a name's DNS answer gets no address asset and no
  `resolves_to` edge. It is kept in the name's `ip_addresses` set elements per
  source, with first seen, last seen and removed (RFC-069 set attributes). The
  answer is counted on the receipt (`ingest_receipts.addresses_on_name`,
  `assets.recorded_on_name` in the receipt API) only after the name's set write
  succeeded; when it did not (the report may not change the name, the
  observation cap, a failed write) the answer takes the normal path after all,
  an address asset recorded as the provider's. Nothing is dropped.
- A port result that carries a host name never links the name to a shared
  address (`ingest/ports.go`); the result stays on the address asset.
- **An address a scan reports results on itself** is still recorded as an
  asset, attribution `dependency` with reason `provider_shared_front_end`
  (`attribution.IsProviderAddress`). Unknown and dedicated addresses keep the
  normal path and the auto-add rules.
- **Inference** (`asset/relationship_inference.go`): a provider address is
  never a service's container; a domain or subdomain contains the services
  named by its own host name (`host:port`, `https://host:port`).
- **Scans** target the name (URL, SNI and Host carry the name). A name whose
  answers include a shared address stays capped to the web ports:
  `AttributionRepository.AddressesOf` adds the shared addresses of the name's
  current `ip_addresses` to the ones its edges hold.
- **Inventory and totals:** the default list (`attribution=approved`) and the
  attributed population leave provider addresses out; `attribution=provider_address`
  lists them (the "Provider addresses (N)" chip). The EASM summary, the
  dashboard asset totals, the inventory overview and the precomputed posture
  surface (`easm_posture_assets`) use the same rule. They stay in the
  attribution counts of their state.
- **Name detail:** `GET /assets/{id}/addresses` returns every address the name
  resolved to, current first, with provider, first seen, last seen and each
  source's record; the web shows them grouped by provider ("Served by
  <provider>") with the history in a dialog.
- **Search:** an inventory search for an address also finds the names that
  resolve or resolved to it (`idx_asset_set_elements_tenant_address`).
- Liveness and enrichment never take a provider address.

## 4o. Certificate exposures per host (built)

A probe of an https service records the certificate the host served
(`service.tls_fingerprint` and a `serves_certificate` edge). The recon
exposure bridge (`internal/app/exposurebridge/host_certificate.go`) judges
each service and certificate pair of an ingest batch, because the host is
what a visitor opens and what the tenant fixes:

| Problem | Exposure | Severity |
|---|---|---|
| past `not_after` | `certificate_expired` | high |
| within 30 days of `not_after` | `certificate_expiring` | medium, high within 7 days |
| before `not_before` | `ssl_issue`, issue `not_yet_valid` | medium |
| no name of the certificate covers the host (SANs, else the subject CN; a wildcard covers one label) | `ssl_issue`, issue `name_mismatch` | medium |
| no name shares the host's registrable domain: another party's certificate, typically a hosting platform's default one | `ssl_issue`, issue `foreign_certificate`, `takeover_candidate: true`, the host's CNAME chain | high |

- The facts come from the TLS handshake, so they hold when the host resets
  every HTTP request: the sensor reads the certificate itself for an https URL
  that failed after the host answered and reports the service with status 0
  (`http_answered: false` in the details). A coverage gap with the recheck's
  cause says the same on the run (sensor-platform-workflow E29).
- One exposure per service and problem (the title names the host, `domain` is
  the host); the details carry the certificate served (fingerprint, names,
  issuer, validity, `certificate_id`). Re-ingest updates `last_seen`.
- A later scan that sees the service serve a certificate without the problem
  resolves it automatically (resolved by nobody, note "the host now serves a
  certificate without this problem"); seeing the problem again reopens it.
  No probe result, no change. Accepted and false-positive exposures are left
  alone.
- The certificate's own expiry exposure is no longer raised when a host of
  the batch served it, and the certificate-level one of earlier releases is
  resolved as superseded. A certificate seen without a serving host keeps the
  certificate-level projection; weak keys, weak signatures and self-signed
  stay on the certificate.
- A foreign certificate is a takeover candidate, not a confirmed takeover:
  `subdomain_takeover` still needs the DNS check's dangling record and a
  matching takeover template (section on takeover confirmation). A host that
  resets every request cannot be confirmed by an HTTP template, so the
  candidate exposure is what surfaces it.
- Isolation: only the ingest tenant's assets are paired, certificates only
  within the same batch, and the automatic resolution is scoped to the tenant,
  the `recon_scan` source and the exact fingerprints computed for the pair.
- Display: `ssl_tls` and `certificates` categories (exposure-taxonomy.md);
  summary variants `ssl_issue.foreign_certificate`, `.name_mismatch`,
  `.not_yet_valid`.

### Stored end dates

A certificate's date is judged when a scan or the Certificate Transparency
sweep reads it. A host that is not read again would stay "expiring soon" after
its date, so a daily step (`certmonitor.ExpirySweep`, controller
`certificate-expiry`) judges the open `certificate_expiring` exposures of both
sources by their stored `not_after`:

- The end date passed: the expiring exposure is resolved and
  `certificate_expired` is raised under the identity the source itself uses, so
  the two never duplicate. Its description says the certificate has not been
  read again and asks to check it. An expired exposure a person decided
  (resolved, accepted, false positive) is left as it is.
- A newer certificate of the host was seen (the service serves one that ends
  later and has not ended; for a Certificate Transparency exposure also a newer
  logged one): the expiring exposure is resolved and nothing is raised.
- A Certificate Transparency sweep that sees a host's newest certificate valid
  beyond the 30-day window resolves the host's expiring and expired exposures
  at once.

The step works per organization in batches of 200, every read and transition
carries the organization, transitions are recorded in the exposure's state
history, and running it again changes nothing. An exposure that cannot be
judged is reported and the step goes on with the next one. The job belongs to
the attack surface module: organizations that switched it off are skipped.
Exposures of out-of-scope assets are left out, so nothing is raised or
announced for them until the asset is in scope again.

## 4p. Dangling DNS lifecycle (built)

Design: research note 422 (internal). Code: `internal/app/easmdns/lifecycle.go`, `service.go`,
`takeover.go`; repository `internal/infra/postgres/easm_dns_repository.go`.

A dangling name is still the organization's asset. The daily DNS check (coverage ledger `dns.dangling`) and
every tenant scan that runs `check.takeover` re-check it; the check keeps its `dangling_cname` open and the
asset tag `dangling_cname` on it until the name points into the organization again.

| Response class (`details.response_class`) | Evidence | Severity | Confirmation |
|---|---|---|---|
| `nxdomain_target` | the CNAME target does not exist | low; medium for a provider where anyone can claim the name; high when the target's domain is unregistered | pending until a takeover template confirms it |
| `provider_unclaimed_page` | a takeover template matched (tenant scan) and the platform resolver shows the name's CNAME chain ending at a provider of the lists, outside the name's registrable domain | high, with `subdomain_takeover` | confirmed |
| `provider_refuses` | the chain ends at a listed provider and the tenant's scans hold an open host-certificate exposure on the name (expired, `foreign_certificate`, `name_mismatch`; `details.tls_state`) | high when the list says anyone can claim names there, else medium | pending (needs review) |

Details also carry `cname_chain`, `target`, `provider`, `provider_claimable` (`yes` or `unknown`).

**Into the organization** (the only automatic resolution): the chain ends under the checked name's registrable
domain or a root domain the tenant has confirmed; with no CNAME, every address is an address asset of the tenant,
attribution confirmed, outside provider space (edge labels); or the name points nowhere (no CNAME, no address).
`provider_refuses` also resolves when the certificate exposures on the name are resolved.

**Suspected takeover:** an open `dangling_cname` whose name now answers from a third party (the missing target
now exists, or the chain moved to another third-party target) is never resolved by the check. It raises
`subdomain_takeover` (high, `check: target_changed`, `confirmation: suspected`, previous and current target).
It shares the identity of a confirmed takeover of the name, so the check never resolves it while a third party
answers; it is resolved with the `dangling_cname` only once the name points into the organization
(`TestLifecycle_TargetAppearsElsewhereRaisesSuspectedTakeover`), or by a person.

From v0.20.0: this lifecycle (commit "dangling DNS lifecycle"). In v0.19.1 `checkDanglingTarget` resolves
`dangling_cname`, `dangling_ns` and the takeover whenever the answer is not dangling, including when the missing
target now exists at a third party.

```mermaid
sequenceDiagram
  autonumber
  participant CT as controller easm-dns-checks, hourly tick
  box API, passive
  participant S as easmdns.Service.run
  participant DB as Postgres, tenant-scoped
  end
  participant R as dnsprobe, EASM_DNS_RESOLVER
  CT->>S: MonitorTenant(tenant), module and setting on
  S->>DB: TryLockTenant easm_dns:tenant:dangling, else skip
  S->>DB: DueTargets: inventory names, pending names only under an active entry, never rejected, 500 max
  loop each name, 30 min budget
    S->>R: A, following CNAMEs, then NS
    alt resolver error or SERVFAIL without lame proof
      S->>DB: SaveState unknown, nothing raised or resolved
    else NXDOMAIN target
      S->>DB: dangling_cname nxdomain_target, tag on
    else answers
      S->>DB: ownedResolution: same registrable domain, confirmed root, confirmed non-shared addresses, or no record
      alt owned
        S->>DB: clear cname, ns, takeover, tag off
      else third party and open dangling with nxdomain or changed target
        S->>DB: suspected subdomain_takeover, keep dangling_cname, tag on
      else listed provider and HostCertificateTrouble
        S->>DB: dangling_cname provider_refuses, tag on
      end
    end
  end
  S->>DB: BulkUpsert raised, ReopenAuto own resolutions only, ResolveAuto cleared
```

**Kept in inventory and scans:** the asset lifecycle worker never demotes an asset with an open
`dangling_cname`, `dangling_ns` or `subdomain_takeover`, so scans keep targeting it.

**Provider lists:** the can-i-take-over-xyz list (CC BY 4.0) and the project's own list
`easmdns/fingerprints/openctem-providers.json` (wins on the same suffix). `hosted: true` marks a provider
that serves every customer name from shared front ends, where a name it no longer serves still resolves.
LadiPage (`ladipage.com`) is measured: a name pointed at it that no page uses gets the provider's page asking
to publish a landing page with that domain, so anyone with an account can claim it. The fingerprints are only
ever read; no request tries to claim a name.

**Isolation:** every read and write carries the tenant id; ownership comes from the tenant's own assets and
attributions only (the same address or root in another tenant proves nothing); the takeover confirmation still
takes only command-bound reports on assets the command covered. The DNS reads go through the platform's
configured resolver (passive); HTTP fingerprints come only from the tenant's sensor in a gated scan.
Per-tenant switch: the EASM DNS check setting.

## 5. Data model (planned)

- **Graph.** Reuse `assets` + `asset_relationships`. Add asset types `asn` and
  `netblock`, and relationship types `announced_by` (IP/netblock → ASN),
  `serves_certificate` (service → certificate), `hosted_by` (asset →
  provider/CDN) and `cname_of` (emitted by DNS resolution). The OWASP Open
  Asset Model is the reference vocabulary.
- **Observations.** Append-only per (asset, facet), where the facets are DNS
  record set, open ports, TLS certificate, HTTP fingerprint, technology set and
  WHOIS/RDAP. Each observation stores a canonical hash. A change of hash is a
  diff, and the diff writes state history and the matching exposure event.
- **Evidence.** `easm_evidence` keyed by tenant and subject (candidate or asset).
- **Time.** `first_seen`/`last_seen` per asset and per observation; the CT
  `not_before` and the passive-DNS first-seen give the earliest external
  evidence, which is what MTTD is measured against.

## 5a. After a decision (built, P0-9)

```mermaid
sequenceDiagram
  autonumber
  actor U as Person
  box API
  participant H as POST /api/v1/easm/candidates/decisions
  participant R as easm.ReviewService.decide
  participant DS as datascope.Enforcer
  participant CS as easm.ConfirmScope.Add
  participant SC as scope.Service.CreateTargets
  participant DB as Postgres, tenant-scoped
  participant E as easm.DecisionEffects.AfterDecision
  end
  U->>H: asset_ids up to 200, state, note (assets:write)
  H->>R: DecideAs(tenant from principal, actor)
  R->>DS: FilterForCaller(tenant, ids)
  DS-->>R: ids outside the data scope go to not_found
  opt state confirmed, a person
    R->>CS: Add(allowed ids)
    CS->>SC: exact domain or ip_address entries, origin confirmed_asset
    SC-->>CS: added, exists, covered, refused, or 403 STEP_UP_REQUIRED (nothing saved)
    Note over CS: skipped as strict, disabled or needs_scope_write
  end
  R->>DB: SaveDecisions or ResetDecisions (automatic), previous state per id
  R->>E: decided ids
  opt rejected
    E->>DB: ResolveRejectedNames: CT and DNS exposures of the name and names under it
  end
  E->>DB: reclassify request for the assets
  E->>E: scope effects Kick: close findings out_of_scope, or reopen on undo
```

**Confirm adds the exact scope entry** (research/117, `internal/app/easm/confirm_scope.go`).
Before a person's `confirmed` decision is saved (review queue, review by rule
"accept selected", or the asset's Ownership tab), each confirmed domain,
subdomain or public address gets the scope entry for exactly its name
(`domain` or `ip_address`, origin `confirmed_asset`) through
`scope.Service.CreateTargets`: guardrails, deny list, signer ledger, one
step-up for the batch (a missing one answers 403 `STEP_UP_REQUIRED` and saves
nothing), one notice to the administrators, and one `scope_target.created`
audit event per entry. Never added: a wildcard or range, a name an active
entry already covers (`covered`), a private or internal name, or a service,
certificate or web endpoint (they follow their host). The answer carries
`scope.entries[]` (`added`, `exists`, `covered`, `refused` with its code; the
entry id makes Undo a plain entry delete) or `scope.skipped`: `strict` (scan
approval Strict keeps confirmation as ownership only), `disabled` (the
organization's `confirm_adds_to_scope` setting is off, or it could not be
read), `needs_scope_write` (the caller has `assets:write` but not the scope
write permission). Automation and rejections never add entries
(`ReviewService.Decide`); people go through `DecideAs`. Existing confirmed
but uncovered assets are not backfilled: they are offered as a suggestion.

A person's attribution decision (review queue `POST /easm/candidates/decisions`
or `PUT /assets/{id}/attribution`) is followed by
`easm.DecisionEffects.AfterDecision`, best effort and only for the assets the
decision stored (tenant and data scope already checked):

- **Reclassify now**: an asset-scoped request on the priority
  reclassify queue, which is drained every minute, so the P2 cap on findings
  of unconfirmed assets lifts (or applies) within two minutes instead of the
  12-hour sweep.
- **Rejection hygiene**: on `rejected`, the name's open CT and
  DNS-check exposures, and those of every name under it, are resolved with
  state history; the CT monitor stops writing exposures for rejected and
  tombstoned names. See
  [certificate-transparency-monitoring.md](certificate-transparency-monitoring.md#rejected-names-identity-and-linking).

## 6. Known limits of what is built

- ~~The CT monitor queries only the first 50 domain assets per tenant.~~
  Fixed in RFC-036 P0: it watches domain assets, verified domains and domain
  scope targets, rotates through all of them (`ct_monitor_state`), retries
  crt.sh and falls back to Cert Spotter. See
  [certificate-transparency-monitoring.md](certificate-transparency-monitoring.md).
- ~~CT discoveries stay exposure events.~~ Fixed in RFC-036 P0: CT names
  become `subdomain` assets with attribution (§4).
- ~~Sensor images ship no recon binaries; workflow steps do not feed one
  step's output into the next.~~ The sensor image ships the recon tools, and
  steps chain through the hop router (§1).
- ~~httpx's favicon, JARM, ASN and certificate fields are dropped.~~ The
  probe's certificate becomes a `certificate` asset (§2 table, §4o
  certificate exposures per host).
- Nothing sets asset scope `external` or `shadow` automatically, so the
  "Shadow IT" change view is empty.

## 7. UI (planned)

Discovery › Attack Surface becomes the EASM workspace. Tabs:

| Tab | Backed by |
|---|---|
| Overview | `GET /easm/summary`: attributed assets, review queue size, new in 7 days, exposures by severity, freshness, coverage |
| Inventory | `/assets` filtered to external, attribution columns |
| Review | `GET /easm/candidates` + evidence; confirm / reject / dependency / monitor only; bulk |
| Graph | `GET /easm/graph?root=` (seed → domain → subdomain → IP → service → certificate) |
| Changes | `/state-history/*` + facet diffs |
| Exposures | `/exposures?source=easm` and EASM findings |

Seeds are edited in Scoping › Boundaries.

## 8. Related

- [External attack-surface sync](external-asm-sync.md): an edge sensor on the internet scans the public scope and its results come in as evidence (`edge_reported`); only the public scope leaves.

- [RFC-036](../rfcs/RFC-036-easm.md): the design, survey, gap list, phases and decisions.
- [RFC-019](../rfcs/RFC-019-certificate-transparency-discovery.md) / [certificate-transparency-monitoring.md](certificate-transparency-monitoring.md)
- [change-detection.md](change-detection.md), [scan-zones.md](scan-zones.md), [asset-identity-resolution.md](asset-identity-resolution.md)
- [RFC-030](../rfcs/RFC-030-scan-work-distribution.md) (politeness), [RFC-034](../rfcs/RFC-034-sensor-network-egress.md) (egress, no evasion)
- ADR-004 [finding provenance](decisions/004-finding-provenance.md): EASM is a technique (`findings.source = easm`), not a channel.
