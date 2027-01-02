# Software components inventory

Design: [RFC-070](../rfcs/RFC-070-software-components-inventory.md). Catalog
and matcher: [vulnerability-matching.md](vulnerability-matching.md) (RFC-066).

## Model

```
software_products (purl_type, purl_namespace, purl_name; tenant_id NULL = from the feed, else tenant-private)
  └── software_versions (raw, normalized, scheme, purl)
        ├── asset_software (tenant, asset, location = manifest path, source = package,
        │                   relationship, dep_scope, depth, licenses, channel, first/last seen, superseded_at)
        │     └── asset_software_edges (parent link → child link, same tenant and asset)
        ├── findings.component_id  (scanner, SCA and matcher findings on that version)
        └── vex_statements          (tenant; product, optional versions or range, optional asset)
```

- A **component** in the API is a package product; a **component version** is a
  `software_versions` row; a **usage** is an `asset_software` row.
- Observed packages are tenant-private catalog rows. A global package product
  is created only by the vulnerability feed; an observation never writes a
  global row (see [global-catalog-trust.md](global-catalog-trust.md)).
- The scope trigger of the catalog rejects a link, edge, finding or VEX
  statement that references another tenant's product or version.

## Capture

Every producer (sensor and CI CTIS dependencies, SBOM upload, finding import,
scanner findings that name a package) goes through one writer:

1. parse each purl (type, namespace, name, version, qualifiers); entries
   without a purl use the ecosystem and name. Namespace and name are
   lower-cased for the types the package URL specification calls case
   insensitive (alpm, apk, bitbucket, composer, deb, github, hex, npm, pypi),
   and a PyPI name has `_` replaced by `-`: the same folding as the finding
   identity, so a package and the findings on it name it the same way;
2. resolve products for the batch (tenant row, then global row, else create a
   tenant-private row);
3. ensure versions (scheme from the purl type; `normalized = raw`);
4. upsert links per asset and location, with relationship, scope, licenses
   and channel (a re-report without a license keeps the recorded one);
5. replace the edges of the reported locations, then recompute `depth`
   breadth-first from the direct links (cycles are tolerated).

A write that linked, removed or superseded packages queues the
organization for the vulnerability matcher
([vulnerability-matching.md](vulnerability-matching.md)). The matcher checks
only products of the global catalog. A package known only to one organization
is not checked by it: vulnerabilities in it come from a scanner's report, and an
SBOM alone does not produce any.

Each link belongs to the channel that listed it (`channel`), and a report
prunes only its own channel's links: another producer's inventory of the
same file is never its to remove.

A list also has the time it was made. `asset_package_lists` keeps, per asset,
channel and location, the newest time a list stated (`observed_at`), the newest
one stated by a complete list (`complete_observed_at`, the only proof that a
package is gone) and the time of the import. A list older than the known one is
left out, and a list never removes a link that a later dated list named. When a
list that is no such proof removes a link, the file's complete times are
withdrawn. The rules, and which importer is complete, are in
[the spec](../specs/package-list-times.md).

| Channel | Lists | Writes as |
|---|---|---|
| `sbom_upload`, `sensor`, `integration` | every package of the locations it names | full snapshot: takes the links it names over, removes its channel's links there that it does not list (with their edges) |
| `ci` | the vulnerable packages and the packages on their paths (trimmed by the CI runner) | partial snapshot: refreshes the links it names without taking them over, removes only CI's own links there that it no longer lists |
| `finding_import` | the packages its findings name | add only |

Links stored before channels were recorded (copied from the legacy component
table, which kept no producer, so the channel cannot be backfilled) are
pruned only by a full inventory, never by a partial list.

A CI run writes the list only for the repository's default branch
(`cirun.writesInventory`): the list describes one line of code. The branch, the event and the
default branch come from the verified token and the platform, never from the
report. A pull or merge request, a tag, a fork event, any other branch
(protected ones too: a release line has its own versions) and a run whose
branch or default branch is unknown leave the list as it is. Their findings
keep the package they name, and the upload's result lists the packages
(`packages_kept_on_run`, `kept_packages`, `packages_note`). What such a
report says about the repository itself (technologies, services) is left out
too: it is software inventory by another name.

Until somebody names the default branch (nothing is stored on the repository;
the connection's own `default_branch` is only a guess), a run of any other
branch adds and refreshes packages and removes none, so the list of a
repository whose default is not `main` does not stand still. Pull and merge
requests, fork events and tags still write nothing.

A sensor's report follows the same rule for a repository asset
(`ingest/inventory_branch.go`). The branch it names is compared with the
default branch stored for the repository:

| The report's branch | Package list |
|---|---|
| is the stored default | written and replaced |
| is another branch | unchanged; the result counts the packages (`packages_not_recorded`) and says why (`packages_note`) |
| any, no default is stored, and the report marks it as the default | stored as the default (source `inferred`, set only if none), then written |
| any, no default is stored, and the report does not mark it | packages are added and refreshed, none is removed |
| is not named | written and replaced; the result says that no branch was named |

A default a code-host connection or an administrator set is never changed by a
report. To let another branch describe the repository, make it the default.
No platform scan command names a branch, so there is none to fall back on.

So a CI run never deletes the rest of a lock file that an SBOM upload or a
code-host connector stored, and an SBOM that later confirms a package CI
listed first takes it over. A scanner finding that names a package only
resolves the version for the finding's `component_id`.

The repository counters (`asset_repositories.component_count`,
`vulnerable_component_count`) are recomputed by the writer once per snapshot.

## Migration from the legacy tables

`components_on_software_catalog` copies every (tenant, legacy component)
pair found in `asset_components` or `findings` into tenant-private products
and versions (package URL parsed in SQL, `%40` decoded, PyPI names
normalised), copies `asset_components` into package links (location = the
manifest path, relationship from `is_direct`/`dependency_type`, scope from
`dependency_type`, licenses split from the license string), turns
`parent_component_id` into edges, repoints `findings.component_id` to the
finding tenant's version, and drops both legacy tables. The down migration
rebuilds them (one global row per package URL).

## Reading

All reads start from the caller's accessible assets (data scope) and the
tenant:

- every number of open vulnerabilities (list, header, versions, where used,
  vulnerabilities tab, graph, SBOM export) uses one condition,
  `packageVulnCond`: an open finding of type vulnerability, not held for
  checking, not only on a side branch, not on an out-of-scope asset, visible to
  the caller, on an asset that still has the version. License violations and
  findings on assets that no longer have the package are shown as their own
  figures ([spec](../specs/component-vulnerability-counts.md));
- the package list groups the in-scope links by product, joins those findings
  on `component_id` for severity (each vulnerability once), KEV and fix counts,
  and returns facets from the same filtered set. Its search `q` matches name and
  namespace; a package URL (`pkg:type/namespace/name[@version]`, parsed and
  canonicalised like a capture) matches that package exactly, and a version
  in it keeps only the links of that version, so counts answer "which assets
  run this version". `name version`, `name@version`, `group:artifact` and
  `group:artifact:version` are read the same way, where a shorter version
  covers the releases below it (`4.17` finds 4.17.15). A CVE id finds no
  package; the page then links to that vulnerability;
- detail, versions, where-used and vulnerabilities answer 404 when the
  product has no in-scope link;
- dependency paths and the graph walk `asset_software_edges` of one in-scope
  asset with a visited set, depth ≤ 10, ≤ 500 nodes and ≤ 20 paths.

## VEX statements

A VEX statement is the organization's word on one vulnerability in one
package: `not_affected` (with a justification or an impact statement),
`affected`, `fixed` or `under_investigation`, for every version, listed
versions or a version range (`>=1.2.0,<1.4.3`, compared like the matcher
compares versions), on every asset or one asset, with an optional expiry.

- **Matching.** A finding is covered when its package version
  (`findings.component_id`) is a version of the statement's product, one of
  its ids (CVE, CVEs, rule id, typed ids) is the statement's `vuln_id`, the
  version is listed or in the range (or none is given) and, for an
  asset-bound statement, the finding is on that asset. When several
  statements cover a finding the most specific governs: one asset over every
  asset, listed versions over a range over every version, then the most
  recently edited.
- **Effect.** `not_affected` never sets `false_positive`: on an open finding
  (new, confirmed, in progress, fix applied) it opens a pending false-positive
  request by the actor `vex` (it needs one more sign-off than the tier, so the
  person who created the statement cannot complete it alone) and the status
  stays; `fixed` resolves it with `vex_fixed` (writing a `fixed` statement, by create, edit or import, needs `findings:verify` in addition to `findings:approve`, because it is a verification act; the service refuses without it); `affected` and
  `under_investigation` only annotate. The finding keeps the statement as
  `vex_statement_id` and its `vex_*` columns show the reason. A finding a
  person closed, and a finding from a human source (pentest, manual, bug
  bounty, red team), is annotated, never closed or requested.
- **Deciding the request.** A request a statement made is judged by the moves
  a statement may ask for (`FindingStatus.VEXMayRequest`), so it can be
  approved on a finding in progress or with a claimed fix; the same move
  asked for by a person, the AI or a ticket is refused there. The mark is the
  `requested_by_actor` the server writes, no request body carries it. The
  organization's finding lifecycle, the second person, the approver pools and
  the recent sign-in apply as to every request. Where the organization's
  lifecycle has no move to a false positive, no request is made
  (`VulnerabilityService.RefusedVEXRequests`) and the finding only carries the
  statement.
- **When it applies.** On create, edit, delete and expiry (in batches of
  1 000 findings per transaction) and to every finding an ingest writes
  later (sticky). A scan that reports a finding again does not reopen a
  finding a standing `fixed` statement resolved.
- **Withdrawal.** Editing, deleting or expiring a statement re-decides its
  findings: the ones it closed reopen (false positive to `new`, resolved to
  `confirmed`) unless another statement covers them. A waiting request no
  statement backs any more is closed (`canceled`, reason
  `vex_statement_withdrawn`) with "The VEX statement was withdrawn" on the
  timeline; one another statement backs stays and names that statement. The
  statements are read again in the transaction that closes the request, so one
  written meanwhile keeps it. A
  request closed so does not keep a later statement from asking again, one a
  person rejected does. Decided requests, and requests of a scan report or an
  uploaded document, are not touched. The daily `vex-request-cleanup` job
  closes the ones earlier releases left waiting. Every status move writes
  a `status_changed` activity entry; every create, edit, delete, expiry,
  import and sticky application writes an audit event with the findings it
  moved. The expiry controller (`vex-statement-expiry`) runs every 5 minutes.
- **Import.** `POST /api/v1/vex-statements/import` reads OpenVEX, CSAF VEX
  and CycloneDX VEX (JSON, 5 MB, 5 000 statements) and stores one statement
  per vulnerability and package (`origin = document`) for one asset or every
  asset; `dry_run=true` previews. Packages not in the inventory, products
  without a package URL and statements about components inside a product
  without a target asset are reported as skipped. An import never overwrites
  a statement written in the organization.
- **Isolation.** The product of a statement is global or the tenant's own
  (trigger), its asset is the tenant's (composite foreign key), and a
  finding can only carry its own tenant's statement (trigger).

## License policy

The `license_policy` settings section (`GET/PUT
/api/v1/organization/settings/license-policy`) lists rules: an SPDX id (or
`id WITH exception`, or a `LicenseRef-`) or a category (`category:copyleft`),
the action `allow`, `review` or `deny`, and optionally the dependency scopes
the rule is limited to. `default` judges a known license no rule matches
(`allow` or `review`); `unknown` judges free text, unknown ids and links
without a license (`review` or `deny`); `review_findings` makes review
verdicts open findings too. At most 200 rules.

- **Evaluation.** Declared licenses are parsed as SPDX expressions (bounded:
  512 characters, 64 terms, depth 16). OR takes the most permissive choice,
  AND the strictest term, several declared licenses must all pass. A rule for
  the id beats a category rule; for the same match the first rule that applies
  to the link's scope wins; a link without a scope is runtime.
- **When.** A policy change re-evaluates every package link of the
  organization (one evaluation per distinct license set and scope); every
  package write (sensor, CI, SBOM import) re-evaluates the assets it wrote.
  The verdict and the deciding rule are cached on the link
  (`asset_software.license_verdict`, `license_rule`).
- **Findings.** A deny verdict opens a high finding, a review verdict a medium
  one when opted in: `source = sca`, `finding_type = license`, tool
  `license-policy`, one per asset, package and declared license set,
  `component_id` the version. The evaluation resolves (resolution method
  `license_policy`) the ones the policy no longer flags or whose link went
  away, reopens them when flagged again and re-grades them when the verdict
  moves between review and deny; it never touches another tool's findings.
  Turning the policy off clears the verdicts and resolves its open findings.

## Authorization

| Action | Permission | Scope |
|---|---|---|
| Read the inventory, paths, graph, export | `components:read` | scoped |
| Import an SBOM | `components:write` | target asset in scope |
| VEX statements (list, read) | `components:read` | asset-bound: asset in scope; product-wide: an in-scope asset uses the package |
| VEX statements (create, edit, delete, import) | `findings:approve`; a `fixed` statement also needs `findings:verify` | asset-bound: asset in scope; product-wide: full data access |
| License policy (read / replace and re-evaluate) | `settings:read` / `settings:write` | config (tenant from the token) |

Module: `components`.

## Limits

| Limit | Value |
|---|---|
| SBOM body | 50 MB (JSON only) |
| Components per SBOM | 100 000 |
| Edges per SBOM | 500 000 |
| Graph depth / nodes / paths | 10 / 500 / 20 |
| Version string | 128 characters |
| Licenses per link | 16 |
| List page size | 100 |
| VEX document | 5 MB, 5 000 statements (JSON) |
| License policy | 200 rules; expressions of 512 characters, 64 terms, depth 16 |
| VEX statement | 64 versions, range of 8 terms, statements of 2 000 characters, expiry within 5 years |

## Web console

- `/components`: the shared list pattern. One line per package (name with its
  ecosystem and package URL, kept in view while the table scrolls sideways;
  versions in use, assets, open findings by severity with KEV, risk, fix,
  licenses, last seen; Fix and License step aside on a narrow table and stay
  under Display > Columns); a KPI strip whose tiles are presets (packages,
  vulnerable, known exploited, fixable); a title row with the view name, the
  count once, Modified and Reset on a changed view, Refresh, Export SBOM and
  More (Import VEX); facets (risk toggles, severity, ecosystem, dependency,
  scope, license) under Add filter (key `f`) and in a sheet on phones, every
  filter a removable chip; search, sort, page and every filter in the URL;
  Import SBOM (asset, file, preview, import) as the page's primary action and
  Export SBOM (format, one asset or every visible asset). An empty inventory
  says how to get data. Phones show a card per package with fixed slots. No
  selection: the list has no bulk action.
- `/components/{id}`: header with the package URL, licenses, KEV and risk;
  tabs Versions (upgrade advice: the version that fixes what is open in the
  package, how many vulnerabilities it fixes and what stays open; it is worked
  out from the published fixes, not from affected version ranges, see the
  [spec](../specs/component-upgrade-advice.md)), Where used (asset,
  version, direct or transitive, scope, manifest, open findings; the paths
  that bring the package in; the asset's dependency graph) and
  Vulnerabilities (links to the findings of each CVE).
- `/components/{id}?tab=vex`: the VEX statements about the package (status,
  justification, versions or range, every asset or one, review date, imported
  or written); New, Edit and Delete with `findings:approve`. `/components`
  has Import VEX (file, optional asset, preview, import).
- `/settings/license-policy` (Scanning group): enable, default and unknown
  verdicts, review findings, ordered rules with scopes; saving shows what the
  re-evaluation flagged, opened and resolved.
- The dependency graph is laid out left to right from the direct packages,
  highlights packages with open vulnerabilities and every path to them, is
  searchable and keyboard operable, and has a tree list view (the default on
  phones).
- Findings filter chips resolve a `component_id` through
  `GET /components/versions/{versionId}`.
