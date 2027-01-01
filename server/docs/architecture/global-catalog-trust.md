# Global catalog trust: who may write shared data

OpenCTEM keeps a few catalogs that **every tenant reads**: the CVE catalog
(`vulnerabilities`), the component catalog (`components`), and the license
dictionary (`licenses`). Each tenant's findings and dependencies point into
them. A value written there is shown to, filtered on and prioritized by every
organization on the platform.

That makes the writer of each shared field a security decision. A tenant's own
sensors, SBOM uploads and administrators are trusted for that tenant's data
only. If tenant input can set a shared field, one tenant decides what all the
others see. A hostile or compromised sensor, or just a buggy one, could:
- hide a critical CVE from everyone's "critical" filter;
- mark CVEs exploited or KEV-listed;
- attach a copyleft license to a popular package in every tenant's license
  report.

## The rule

> Shared catalog fields are written only by trusted sources. A tenant's
> observation is stored on that tenant's own rows, and that tenant's views read
> it from there. Tenant input can **create** an identity-only CVE entry (a
> stub) for something the feeds do not know yet. It can never **change** an
> existing one, and it never supplies a CVE's text.

| Data | Trusted writer | Tenant input may | Tenant observation lives on |
|---|---|---|---|
| CVE identity (`cve_id`) | — | create the row | — |
| CVE title, description, CVSS, severity, references, versions, dates | the CVE corpus (`cve_records`, from the vulnerability feed); the CISA KEV name and description | nothing: a new row is filled from the corpus, or is an identity stub (title = the id) until the corpus import fills it | `findings.title`, `findings.description`, `findings.severity`, `findings.cvss_score`, `findings.metadata` (references, fixed versions) |
| `epss_score`, `epss_percentile` | EPSS feed (`epss_scores`) | nothing | `findings.epss_score` (also from the feed, via enrichment) |
| `cisa_kev_*` | CISA KEV feed (`kev_catalog`) | nothing | `findings.is_in_kev` (also from the feed) |
| `exploit_available`, `exploit_maturity` | CISA KEV feed (KEV means exploited) | nothing | `findings.exploit_available` (read by the list filter, the CVE groups and the tenant CVE views through one predicate, `vulnerability.FindingExploitAvailableSQL`) |
| Component identity (`purl`, name, version, ecosystem) | — | create the row | — |
| Component description, homepage, metadata | first report | set them only when it creates the row | — |
| Component licenses | none (the shared `component_licenses` table was dropped by migration 001491) | nothing | `asset_components.license` |
| License dictionary (`licenses`) | the platform seed | add an unknown id (category and risk `unknown`) | — |

### How it is enforced

- **CVE ingest** (`VulnerabilityRepository.UpsertBatchByCVE`, which also backs
  `UpsertByCVE`): `INSERT ... ON CONFLICT (cve_id) DO NOTHING`, with nothing
  from the report but the CVE id (`CVEProcessor.ProcessBatch` sends no more).
  A CVE the corpus holds gets the corpus record (`origin = 'nvd'`); any other
  becomes an identity stub (`origin = 'report'`: title = the id or the CISA KEV
  name, no description but the KEV one, no CVSS, references, versions,
  remediation or dates). The risk columns are taken from
  `LEFT JOIN epss_scores / kev_catalog`, never from the report. The row ids of
  existing CVEs are read back separately. The old fill-blanks merge and the OR
  on `exploit_available` are gone.
- **Stub fill**: the corpus import fills every stub of the CVEs it writes, in
  the same transaction (`fillCatalogStubsFromCorpus`, from
  `CVECorpusRepository.ApplyPage` and `ApplyFeedChunk`), and so does the
  matcher's `EnsureDefinitions`. The fill replaces every content column and
  clears the ones only a report could have set; the row becomes
  `origin = 'nvd'`.
- **Catalog reads**: the list (`GET /api/v1/vulnerabilities`, its total and
  its filters) and `/{id}` show the caller's own CVEs, those of findings it
  may see: the organization from the authenticated principal, the data scope
  and the pentest member rule (`VulnerabilityFilter.CatalogView`). A finding
  not linked to its row yet counts by its CVE id. The list reads those findings
  once per request and the catalog rows by key, so its time follows the
  caller's findings, not the size of the catalog
  (`TestVulnerabilityListBudget_DB`). `/cve/{cveId}` answers any
  CVE the public feeds know: from the row when the caller has such a finding,
  otherwise from the feeds alone (`GetFeedRecord`: `cve_records`,
  `kev_catalog`, `epss_scores`) with an empty `id` and an empty list of
  affected assets. A CVE no feed knows answers 404. The response carries no
  `created_at`/`updated_at` and the list never sorts by them (the old sort keys
  sort by `published_at`/`modified_at`).
- **Feed propagation**: after every EPSS or KEV sync,
  `ThreatIntelRepository.PropagateToVulnerabilityCatalog` copies the feeds onto
  the catalog. Only rows that differ are written. A CVE that CISA removed
  from KEV is pruned from `kev_catalog` by the next sync (at most 25 removals
  and 2 % of the catalog per sync; a larger drop is treated as a bad feed and
  skipped), and the propagation then clears its KEV columns and
  `exploit_available`. The findings reconciliation clears `is_in_kev` and
  `kev_due_date` on its findings, on every status; severity is not lowered.
- **Tenant API**: there is no `POST /api/v1/vulnerabilities` or
  `PUT/DELETE /api/v1/vulnerabilities/{id}`: every tenant role gets 405. (They
  were refusal stubs answering 403 until the route audit removed them.) An organization's admin used to be able to edit or delete a CVE that
  every other organization's findings point to. A platform-operator editor, if
  one is ever needed, belongs under the admin realm (`/api/v1/admin`).
- **Components** (`ComponentRepository.Upsert`): `ON CONFLICT (purl) DO
  NOTHING`. Previously the last writer overwrote description and homepage,
  and metadata was merged.
- **Licenses**: ingest and SBOM import call `EnsureLicenses`, which validates
  the ids and adds unknown ones to the dictionary without changing existing
  entries. The tenant's licenses are then stored on its own `asset_components`
  row (`AssetDependency.SetLicense`). A re-scan that declares no license keeps
  the recorded one.

### Issue definitions (RFC-044)

Since RFC-044 P1 the CVE catalog is the definition catalog: it also holds
scanner rules, templates, advisories without a CVE and **tenant-scoped**
definitions (custom rules, pentest issues, a rule id a sensor reported that no
curated pack knows). The rule above extends to them, and the schema enforces
it ([vulnerability-model.md §9.2](vulnerability-model.md#92-isolation-and-trust-in-the-schema)):

- A tenant definition is visible to its tenant only; no row of another tenant
  (finding link, identifier, relation, taxonomy link, merge target) can point
  at it, and its scope never changes.
- A report may create a global **identity stub** for an advisory id nobody
  has reported (title = the id, no reporter text); a rule id a sensor reports
  becomes a tenant definition, never global content.
- Global aliases come only from OSV, GHSA or the CVE List; global relations
  and taxonomy links only from feeds or the rule-catalog import. An alias a
  report asserts is stored on that tenant's finding (`finding_definitions`,
  role `alias`), never as a global identifier, so a hostile sensor cannot
  merge or rename global definitions.

### Tenant views read the tenant's observation first

The descriptive fields of a CVE come from whichever tenant reported it first,
so they must not decide what another tenant's view shows:

- **Active CVEs list and stats** (`ListActiveCVEsByTenant`,
  `GetActiveCVEStats`) and a component's vulnerability list:
  - severity is the worst severity among *this tenant's* findings for the CVE;
  - CVSS and EPSS prefer this tenant's findings, then the catalog;
  - KEV is the finding's `is_in_kev` or the catalog's feed-written KEV columns;
  - exploit availability is the feed-written catalog flag or this tenant's own
    scanner verdict.
- **Findings grouped by CVE** and **related CVEs** use the finding's severity
  before the catalog's. Before this change `COALESCE(v.severity, f.severity)`
  always picked the catalog, because `v.severity` is never NULL.
- **Dashboard average CVSS** uses `COALESCE(f.cvss_score, v.cvss_score)`.
- **License reports** (`GetLicenseStats`, the license-risk breakdown) read
  `asset_components.license`.
- **Fixed versions of a finding's package**: a CI or sensor report does not
  write the catalog, so each finding keeps the scanner's fixed versions in
  `findings.metadata.fixed_versions` (de-duplicated, at most 20, each at most
  64 characters; trivy's comma-separated list is split). The single-finding
  response merges them with the catalog's, picks the nearest fix for the
  installed version (`component.fixed_in`, same major line first,
  `fixed_in_major` when it is not) and builds `package_fix`: the version that
  fixes the most open findings of the same package version on the same asset,
  which of them it fixes, and, when the installed line no longer receives
  fixes, the lowest version that fixes all of them. Whether a version fixes a
  finding is decided from the published fixes, not from affected version ranges
  ([rule](../specs/component-upgrade-advice.md), R9 to R12)
  (`vulnerability.PlanPackageFix`). The plan reads only that tenant's open
  findings on that asset (`FindingRepository.ListPackageFixSiblings`), which the
  caller can already see through the finding.
- **Advisory facts of a finding**: the scanner's references (http(s) URLs with
  a host, at most 25 of at most 512 characters), the advisory's published and
  modified dates and the primary CVSS source stay on the finding
  (`metadata.references`, `advisory_published_at`, `advisory_modified_at`,
  `cvss_source`). The single-finding response returns them as `intel`, with
  the date of the EPSS score and the CISA KEV date added (and ransomware use)
  read from the feeds (`epss_scores`, `kev_catalog`) for the finding's CVE.
- **How the package reaches the project**: a scanner that reports
  `vulnerability.is_direct` and `vulnerability.dependency_path` (CTIS; trivy
  through the CI runner or an uploaded trivy report) has them kept as
  `metadata.dependency` = `{direct, path}`: the path runs from the direct
  dependency to the vulnerable package, at most 32 package ids of at most 256
  bytes, ids with control characters dropped; a longer chain keeps its first
  entry and the entries nearest the package. Unlike the other metadata keys a
  later sighting replaces it, since it describes the lock file as last
  scanned. The single-finding response returns it on `component` as
  `dependency_type` (`direct` or `transitive`, over the asset's dependency
  list) and `dependency_path`, with `manifest_line`, the package's line in
  the finding's lock file. It is read only through a finding the caller can
  already see.

Display-only fields (a CVE's title in a list, a component's description) still
come from the catalog. For a CVE they come from the feeds (or are the bare id
of a stub); a component's description is still the first reporter's, but it
no longer changes any number, filter, sort order or flag a tenant acts on.

## Other platform-wide data tenants must not change

A sweep of every tenant-reachable write route for rows shared by all tenants
(tables without `tenant_id`, and system rows of tables with a nullable one)
found these, now closed:

| Data | Was | Now |
|---|---|---|
| Threat-intel feed sync (`threat_intel_sync_status`, `epss_scores`, `kev_catalog`) | `POST /threat-intel/sync` and `PATCH /threat-intel/sync/{source}` let any organization's admin run the sync or switch EPSS/KEV off for everyone | no tenant write route (405); the platform administrator uses `GET/POST /api/v1/admin/threat-intel/sync` and `PATCH /api/v1/admin/threat-intel/sync/{source}` (ops_admin+, audited `threat_intel.sync` / `threat_intel.sync_toggle`) |
| System scan workflow templates (`scan_workflows.is_system_template`, e.g. Quick Scan) | readable by every tenant (so it can clone them), but `DELETE /scan-workflows/{id}` and the step add/update/delete routes did not check `is_system_template`: a tenant could edit the Quick Scan step or delete the template, cascading to every tenant's runs of it | 403 (`getWritableTemplate`); clone it to change it |
| Starter scan profiles and workflows (`scan_profiles.is_system`, `scan_workflows.is_system_template`) | sharing was decided by the flag alone, whatever tenant owned the row | shared only when flagged AND owned by the system tenant (`sqlSystemScanProfile` / `sqlSystemScanWorkflow` in `internal/infra/postgres/system_rows.go`); a flagged tenant row is private to its owner. `tools/lint/tenantsql` `TestNoFlagOnlySystemBranch` refuses a flag-only `OR` branch |
| Other tenants' scan workflows on tool deactivation | deactivating or deleting a tenant's custom tool deactivated every active scan workflow, in any tenant, with a step using a tool of that name (names are unique per tenant, so a custom tool named `nuclei` hit everyone) | only the tool's own tenant's pipelines (`FindPipelineIDsByToolName` is tenant-scoped) |

Left as is, by decision: `pentest_finding_templates.usage_count` is bumped
when any tenant uses a system template. It is a shared popularity counter, not
something another tenant relies on; no content of the template changes.

Guarded already (checked, unchanged): the CVE catalog (above), components and
licenses (insert-only), platform tools/categories/capabilities, system roles
and permission sets, system pentest templates, scan profiles, the settings
row of the caller's own tenant, and catalogs with no tenant write route at all
(asset types, finding sources, compliance frameworks, modules, permissions,
event types, CTEM ids; target mappings are admin-only).

## Migration 000233

Data already written by tenants is corrected once:

1. The risk columns of every CVE (EPSS, KEV, `exploit_available`,
   `exploit_maturity`) are cleared and rebuilt from `epss_scores` and
   `kev_catalog`.
2. Existing `component_licenses` links are copied onto each tenant's
   `asset_components.license` where it is empty, so license reports do not go
   blank. Existing links cannot be traced to the tenant that declared them, so
   every tenant keeps exactly what it saw before. New scans record only their
   own licenses. `component_licenses` was no longer read and migration 001491
   dropped it.

The down migration does not restore the cleared risk values: they were written
by tenant input into a catalog every tenant shares, which is the defect being
fixed.

## Migration catalog_report_stubs

Global CVE rows a report created before the stub rule (`origin = 'report'`)
are corrected once:

1. Their report-written content (title, description, severity, CVSS,
   aliases, references, versions, remediation, dates) is copied to
   `vulnerability_report_content_archive`, a platform table no API reads.
2. They are reset to identity stubs.
3. Those whose CVE the corpus already holds are filled from it
   (`origin = 'nvd'`); the rest are filled by the next corpus import that
   brings their CVE.

The reporting organization keeps its own text on its findings, which never
read it from the catalog row. Migration `drop_unused_tables` dropped the
archive; the pre-upgrade backup keeps its rows. After that migration, going
back past `catalog_report_stubs` restores no text.

## What users notice

- On a deployment where the EPSS or KEV sync is off, the catalog's EPSS, KEV
  and exploit flags stay empty. A tenant still sees its own findings' EPSS, KEV
  and scanner-reported exploit flag.
- A scanner-reported "exploit available" now counts only for the tenant whose
  scanner reported it.
- An organization can no longer create, edit or delete CVE catalog entries
  through the API (403).
- A component's description and homepage keep the first value reported.
- The CVE catalog list shows the CVEs of the findings a person may see, not
  every CVE on the installation. Any CVE the public feeds know can still be
  opened by its id.
- A CVE the vulnerability feed does not know yet shows as its bare id; the
  scanner's text stays on each organization's findings. It gets its
  description and CVSS from the next feed import that brings it.
