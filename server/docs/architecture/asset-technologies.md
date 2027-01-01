# Asset technologies

Design: [RFC-112](../rfcs/RFC-112-asset-technologies.md).

What a fingerprinting probe detected on an asset: web server, framework or CMS, language, JavaScript
library, CDN, hosting, WAF or security service, analytics, security header, other.

## Flow

1. A report states technologies either typed (`asset.technologies[]` with name, version, CPE,
   categories, confidence) or loose (`properties.technologies`, `"Name:version"` strings, as httpx
   sends them).
2. Set reconciliation (RFC-069, `internal/app/ingest/attribute_sets.go`) records both forms as the
   source's observation of the `technologies` set. `writeResolvedSet`
   (`internal/infra/postgres/asset_attribute_set_repository.go`) collapses the resolved set to one
   element per name (`assettech.Collapse`) and writes it as `asset_technologies` rows in the same
   transaction: missing rows inserted (categorised by name), changed versions updated, rows no longer
   shown deleted.
3. `recordTechnologies` (`internal/app/ingest/technologies.go`) sanitizes and classifies each detection
   (`pkg/domain/assettech`) and enriches the existing rows (tool category, confidence, source, last
   seen). It never adds a row.
4. `assets.properties.technologies` (and the synonym `technology`) is retired: `Asset.SetProperty` /
   `SetProperties` drop it, and `tests/unit/retired_technologies_property_test.go` fails on any read in
   the API or the web console.
5. `recordSoftware` (`internal/app/ingest/software.go`) turns a technology into a software component
   only when `assettech.IsSoftwareCandidate` holds: software kind and a version or CPE, or a name the
   curated list knows for a public application (`software.IsCuratedAppName`; the version is hidden, the
   product is certain). A version-less detection of any other name (a private product, a CDN, a header)
   stays a technology, so a private name never becomes a catalog row this way. An HTTP `Server` header
   that is only a curated name ("nginx") is linked the same way. Technologies stored before this rule
   are linked once by the `asset-software-link-backfill` controller
   ([vulnerability-matching.md](vulnerability-matching.md#version-hidden)).

Template scanner info matches add technologies through the template facts
mapping ([template-facts.md](template-facts.md)): source `nuclei`, confidence
below 80. Their rows are secondary: a later write by a fingerprinting probe
or a detection rule takes the row's source, category, vendor and CPE, and a
secondary write fills only what is unknown, so a template detection never
relabels what the probe saw.

Detection rules ([rule-packs.md](rule-packs.md)) add technologies from what a report states about a web
service (`Server` header, title, cookie names, favicon hash, script paths); their source is
`rules:<pack>@<version>` or `rules:organization`, and a tool's own report of the same technology wins.

## Software and findings

A version-match finding ([vulnerability-matching.md](vulnerability-matching.md)) is built on a
software link (`asset_software`): a product and version a probe, a service banner, a port scan or an
OS detection saw on the asset. The technologies and the links follow the same observations, so the
Technologies tab and the Findings tab of an asset agree.

**A technology its source no longer sees ends its software.** When a set observation (an HTTP
probe's full reading of the asset) leaves out a technology and no other source still shows it, the
links that technology made (`source = 'technology'`) get `gone_at` = the observation time, in the
same transaction (`endRemovedTechnologyLinksTx`, `internal/infra/postgres/asset_technology_software.go`),
and the organization is queued for the version matcher. A gone link is not current:

- the matcher (`TenantMatches`, `AssetMatches`) creates no finding from it, even for a CVE published
  later;
- on its next pass the findings built on it lose their basis: `LinkStates` reports the link gone and
  the finding becomes `observation_state = 'stale'` (`CloseNotObserved`): status kept, never closed as
  fixed without proof;
- a later sighting of the same version clears `gone_at`; the matcher makes the finding present again.

**Only a page the probe read removes anything.** The list of an HTTP probe (`httpx`, `wappalyzer`,
`webanalyze`, `whatweb`) is the whole set only when its report asset states a 2xx status and the
answer is not a block, challenge or rate limit page (`pageRead`, `internal/app/ingest/attribute_sets.go`).
A 404, 403, 5xx, redirect, block page or a report without a status adds what it saw and removes
nothing. The check uses the status, title and server header only, so a challenge page that answers
200 with an ordinary title is not recognised.

A version change (PHP 7.4 to 8.3) is not gone: the new version supersedes the old link through the
version history, and the matcher closes what the new version is not affected by as fixed through the
organization's closing mode, and moves what it still is affected by to the new version (evidence and
title). A link older than the observation (a late report) is never ended by it.

**Every current link is a technology.** `asset_technologies.product_id` is the product of the
current link (not superseded, not gone, established, not a package) the technology stands for;
findings reach it through `findings.component_id` (the link's catalog version).
`SyncSoftwareTechnologies` runs after every link write (`UpsertLinks`), in its own transaction,
locking the asset rows in id order as set reconciliation does: a row that names the link's product
or its technology name gets the product; a link no row names (a service banner's software) adds a
row with `in_set = false`, the name the tool gave (the link's evidence, its own version removed) or
the product's name, the link's version (`CleanVersion`), confidence and sightings, and the source
`software:<link source>` (shown as "Service banner", "Port scan service detection", "Operating system
detection" or "An earlier scan"); a row only a link kept leaves when no current link backs it. A
set's own version is never replaced by a link's. `in_set` rows are the reconciled set; set
reconciliation reads only those, so its timeline never counts a link's row as a change.

**Reading.** `GET /api/v1/assets/{id}/technologies` adds `still_reported` (= `in_set`) and, for a
caller with `findings:read`, `open_findings`, `finding_component_ids` and `finding_versions` per
technology with a product: the asset's open findings (open status, not branch-only, not held; a
member counts under the findings list's member visibility rule) on the current links' versions. The
console shows "N open findings" linking to `/findings?asset_id=…&component_id=…` with the same open
statuses, and "(matched on version …)" when the findings' version differs from the shown one.

**Backfill** (migration `asset_technologies_software_backfill`, a data change): links whose
technology a set observation had already removed (and no source still reports) are marked gone at
that removal and their organizations queued for the matcher; then the current links are linked to
the technologies that name them, and the missing ones added (category `other` until the next
sync classifies them).

Detector (`tests/integration/asset_technologies_software_test.go`): for an asset, every distinct
(product, version) of its open, non-package version-match findings built on a current link is a
technology of the asset with that product and version.

## Software seen in finding responses

An HTTP probe reads one page, usually the root. A template scan often gets answers from other paths
of the same origin that state what runs there. Before a scan report's technologies and software are
recorded, the ingest reads the HTTP exchanges of its findings
(`internal/app/ingest/response_software.go`): the `Server` and `X-Powered-By` response headers, and
the `generator` meta tag of a 2xx text answer. A product and version found there joins the report
asset's technologies, so the technology list, the software links and the version matches see it like
any other sighting. A link that had been ended comes back (`gone_at` cleared) and the organization
is queued for the version matcher.

The response text is written by the scanned system, so it may only confirm what the inventory
already holds:

| Risk | Rule |
|---|---|
| The system states software it does not run | Nothing new is recorded. Only the exact product and version the asset already has, not superseded by another version, is seen again. At most a finding stays open; none is closed. |
| A block page or a load balancer answers | The exchange is skipped when the block page screen holds the finding; 5xx and 429 answers are skipped. |
| A check sends a header and receives it back | A value is dropped when the request (URL, headers or body, decoded) carries the header name or the version. |
| The answer comes from another system | Scheme, host and port of the request URL must be those of the asset the finding points to. |
| A write to another organization | Only assets the report may change; the lookup of known versions is filtered by organization. |
| An old or hand-entered report | Only scan reports are read; a report observed before a link ended does not restore it. |
| A very large report | At most 200 responses per asset, the first 64 KB of a body, the banner parser's limits. |

A 404 answer with `X-Powered-By` counts: the application answered. Its `generator` tag does not.

Limits: only assets whose value is a URL; only links without a location; the version and its
qualifier must be the same. The HTTP probe's silence does not end a version a response stated,
while that sighting is fresh.

## Operating systems

A scanner states what an asset runs as one reading ("Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on
Rocky Linux release 9.6 (Blue Onyx)" from the Nessus `operating-system` host property, nmap's best
`osmatch`, "Microsoft Windows Server 2019 Standard Build 17763") and sometimes CPE names (the
`cpe-N` host properties, `identity_hints.os_cpe`). A technology a tool files under an operating
system category (`operating-system`, `Operating systems`, `os`) and the CPE hint are one reading.

- **Split.** `software.ParseOS` (`pkg/domain/software/osfacts.go`) turns the reading into at most
  two components: the system (distribution or edition: `cpe:2.3:o:rocky:rocky_linux:9.6`) and, for
  Linux, the kernel (`linux:linux_kernel`, upstream version `5.14.0`, vendor build
  `570.22.1.el9_6`, architecture `x86_64`). A kernel a distribution names without its release gets
  the distribution as its build. A range guess ("Linux 4.15 - 5.8") names no version. Windows
  editions map to `microsoft:windows_server_<year>` (`_r2`) or `windows_<n>`, with the NT build
  (`10.0.17763`, plus the update revision when given). Names, versions and CPE parts come only from
  a fixed table or digit patterns; the reading itself is kept as evidence only.
- **Scanner CPEs win.** An OS CPE the scanner gives replaces the identity the text suggests; its
  version wins unless the text's extends it (CPE `22`, text `22.04`). A reading the parser does not
  know stays a technology as the tool named it (category Operating systems).
- **One name everywhere.** Ingest replaces the reading by its components before the technologies
  set, the technology rows and the software inventory read it (`internal/app/ingest/os_facts.go`):
  the set holds "Rocky Linux:9.6" and "Linux Kernel:5.14.0-570.22.1.el9_6", so a kernel update is a
  version change of one row, never a new row. A component becomes software (source `os`, evidence =
  the reading) when it has a version or a scanner CPE named it; a scanner at confidence 80 or more
  is an active probe for the version history. The hint alone (no reading) adds software only.
- **One row per component.** `SyncSoftwareTechnologies` picks the row a link stands for: a row the
  set shows before a row only a link kept; then the row already naming the product, the row with
  the product's CPE identity, the row named like it (`_` = space), and for an operating system link
  the row of the whole reading (stored before the split). Another row only a link kept for the same
  product is removed (the chosen row shows the same link); another set row stops naming it. Its
  last seen is the latest of its sources. `still_reported` is false only when neither the set nor a
  current link shows the row.
- **CVE matching.** A vendor ships fixes without changing the version a scanner reads (back-ports
  in a distribution kernel, cumulative updates on Windows), so upstream ranges on that version give
  false positives. The matcher reads an `os` link only when `software.OSVersionMatchable` holds: an
  upstream kernel (no vendor build, three version parts) or a Windows build with its update
  revision. Any other `os` link is a vendor build: the Software tab shows "Vendor build" ("CVEs come
  from the scanner's checks and the vendor's advisories") and `vendor_updates: true`; a finding the
  matcher made on it before stays as it is (its link reports the version not evaluated, so the
  missing match never closes it).

- **Stored readings.** The software link job (`internal/app/assettech/software_links.go`,
  version 2) splits the readings stored before this: a row in category other or operating_system
  whose name the parser knows moves to Operating systems and its components become software (seen
  at the row's last sighting, the row's confidence), so the sync above merges the hint's
  link-only row into it. It only sets categories and adds links; it is resumable per tenant and a
  second run changes nothing. The next scan of the asset replaces the reading row with the
  component rows.

Detector: `tests/integration/os_software_components_test.go`.

## Categories and kinds

| Category | Kind |
|---|---|
| web_server, framework, language, js_library, operating_system, other | software |
| cdn, hosting, waf | infrastructure |
| security_header | http_security |
| analytics | marketing |

`assettech.Classify`: curated name list, then the tool's categories, then `other`.

## Reading

Asset responses embed `technologies` (name, version, category; 20 per asset on a list, all on one
asset), read with one query per page (`ListByAssets`).

`GET /api/v1/assets/{id}/technologies` (`assets:read`, tenant and data scope, 404 on a miss), ordered by
category and name, at most 500 rows.

## Filtering

`GET /api/v1/assets?technology=nginx,next.js&technology_category=cdn` adds `EXISTS` conditions on
`asset_technologies` (pinned to the asset's tenant, indexed by `(tenant_id, name_key)` and
`(tenant_id, category)`) to the scoped list query. `GET /api/v1/assets/technologies` lists the
options over the assets the caller may list (`dataScopeCondition`, the list's predicate). The
inventory filter panel has a Technologies section (categories, then searchable technologies).

## Limits

Name 128 bytes (no control characters, valid UTF-8), version 64 bytes, source 100 bytes, confidence
0-100. Per report: 100 technologies per asset, 5000 in all.
