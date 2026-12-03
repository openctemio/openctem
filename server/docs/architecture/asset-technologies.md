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

## Categories and kinds

| Category | Kind |
|---|---|
| web_server, framework, language, js_library, other | software |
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
