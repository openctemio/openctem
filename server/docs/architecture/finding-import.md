# Finding import: results exported by other tools

`POST /api/v1/findings/imports` takes a file another security tool exported,
converts it to a CTIS 2.0 report with the ctis `importer` package, and ingests
it with the uploader's rights. VEX documents are applied to the tenant's
matching findings. The web console's **Findings → Import results** dialog
drives it. Unattended jobs (CI, scheduled tasks, `openctem import`) send it
with a service account's import-only API key, which reaches only this route
and an upload's result ([api-keys.md](api-keys.md), "Import-only keys").

Related: [finding-source-interop.md](finding-source-interop.md) (what a
finding keeps of its source, and `INGEST_VEX`), [deduplication.md](deduplication.md).

## Flow

Checked against the code of v0.19.1 and develop on 2026-11-05 (no change
between them in this area). What ingest does with the converted report is
in [ctis-receiver.md](ctis-receiver.md) and [ingest-receipts.md](ingest-receipts.md).

```mermaid
sequenceDiagram
  autonumber
  actor U as Member or API key
  participant H as FindingImportHandler.Import
  participant I as idempotency store
  participant S as findingimport.Service
  participant Q as ingestqueue.Queue (ingest_jobs, ingest_payloads)
  participant W as Ingest worker (ProcessImportJob)
  participant G as ingest.Service.Ingest
  U->>H: POST /api/v1/findings/imports (multipart, up to 10 file parts)
  H->>H: RequireAll(findings:write, assets:write, assets:import),<br/>step-up when the import can close findings, 6 per minute per tenant, body 110 MiB
  H->>H: actorOf(tenant): the caller's data scope, format or mapping:ref<br/>(resolveMappingFormat in the caller's tenant), parseCoverage
  alt dry_run=true
    H->>S: importPart per file: Convert, count, no write (10 min)
    H-->>U: 200 per-file results, audit asset.imported
  else commit
    H->>I: claimKey (Idempotency-Key, 24 h): replay, 409 in flight, 422 reused, 503 store down
    H->>S: AdmitUpload: tenant queue below its limit (else 429)
    H->>S: StagePart per part (sealed per tenant), request fingerprint
    H->>S: CommitUpload(principal, digest)
    S->>Q: Recent(principal, digest, 10 min): same upload replayed
    S->>Q: Admit again, ingest_receipts upload row (queued),<br/>job finding_import, lane interactive, one per tenant at a time
    H-->>U: 202 receipt_id, Location /api/v1/findings/imports/{id}
    W->>Q: claim the job
    W->>S: currentKey, currentCaller: key active, member active,<br/>rights only narrowed (else uploader_not_permitted)
    W->>S: resolveScope(caller) again, resolvePin in the job's tenant<br/>(else mapping_unavailable)
    W->>Q: Parts (open sealed payloads), markProcessing
    loop each file part
      W->>S: ImportUpload: Convert (detect, OpenZip limits, KB pairing)
      S->>G: Ingest(report, partial, Options.Actor = uploader scope,<br/>Receipt = upload, SourceKind import)
      S->>S: ApplyVEXStatements, closeUncovered (coverage=full only)
    end
    W->>S: FinishUpload (receipt completed or failed), AuditImport
    W->>Q: job completed, stored parts deleted
  end
  U->>H: GET /api/v1/findings/imports/{id}/result?wait=10
```

- A job that fails for good (`ingestjob.Permanent`) is dead-lettered and
  its receipt failed with the fixed code (`DeadLetter`). Retries and
  back-off are the ingest worker's ([ctis-receiver.md](ctis-receiver.md#flow)).
- The tenant of the job is the stored row's, never the envelope's; the
  envelope only narrows (`currentCaller` keeps a flag only when both the
  record and the current role grant it).

## Formats

The pinned ctis module decides which formats are read
(`importer.AllFormats()`; the response lists them as `supported_formats`):
Nessus v2 XML, Qualys host detection XML with an optional KnowledgeBase,
SARIF 2.1.0, trivy, grype, semgrep (and opengrep), gitleaks (and
betterleaks), nuclei, ZAP (JSON and XML), vuls, CycloneDX (SBOM, VDR, VEX),
SPDX, osv-scanner results, CSAF 2.0, OpenVEX, DefectDojo Generic Findings
JSON, the generic `bounty_report`, and the inventory formats nmap XML,
testssl.sh JSON, ffuf, S3Scanner, arjun, a line list (`format=lines`) and CTIS
2.0 itself (ctis v2.0.2). A `bounty_report` file is
read, but its findings get the source `external` (no tool name in the
ingest table matches) and the importer's `extensions[io.openctem].bounty_report`
is not read into `metadata.bounty_report`, so they are not `bug_bounty`
findings ([bounty-reports.md](bounty-reports.md#status)). Each importer has a mapping spec, golden
fixtures and a field-coverage test in the ctis repository
(`docs/importers/`). The API never branches on the format: it calls
`importer.Detect`, `importer.Parse` and `importer.OpenZip` only, through one entry
point, `findingimport.Convert` (content sniffing, archive limits, KnowledgeBase
pairing), which any other caller that accepts exported files reuses.

## Nessus host inventory

A credentialed `.nessus` file describes the inside of each host. The ctis
importer (mapping: the Nessus importer page of the ctis repository) emits it and ingest stores
it like any other CTIS report:

- `cpe-*` host properties become technologies with a CPE 2.3 name
  (`asset_technologies`); a CPE technology is also software of the asset
  (`recordSoftware`), so vulnerability matching finds CVEs from it even when
  the export carries none.
- The package lists of Software Enumeration (SSH) and Windows Installed
  Software Enumeration become dependencies with `asset_ref` set to their host.
  `ComponentProcessor.resolveDepAssetIDs` honours `asset_ref`: a package goes
  to the host it names, and is skipped when that host was not stored (out of
  scope, left out), never moved to another host of the file. An import writes
  packages add-only (`software.SnapshotMode`).
- `netstat-listen-*` sockets become open-port services with
  `observed_from` (`host`: only the host's socket table shows it; `network`:
  the scanner also reached it), `bind_address` and `process`
  (`addLocalListenerProperties` reads only these keys of
  `technical.service.details`). Loopback-only sockets are not services.
- `ssh-fingerprint` keys are kept in the host's properties
  (`ssh_host_key_fingerprints`); CTIS identity hints have no SSH key member,
  so they do not match hosts yet.
- A file without plugin details gets the importer issue "export lacks plugin
  details; re-export with full plugin attributes", shown on the import result.

## What a Nessus import closes

A `.nessus` file says what it proves about the findings it does not hold
(ctis `ImportCoverage`): per host when its scan ended, whether it finished,
whether the scan logged in and the local checks ran, and which plugins and
plugin families the scan policy ran. The uploader declares nothing: the close
scope is the file's own hosts (`findingimport.closeByFileCoverage`). Nessus
results sometimes leave out findings that were mitigated or moved; the rule
is that no finding stays open for ever, and nothing closes without proof.

An open finding of the file's tool on one of its hosts that the upload did
not report is a candidate, and gets exactly one outcome:

| Outcome | When |
|---|---|
| closed `not_in_scan` | the file is complete, the host finished, the check ran (its plugin, or its family whole), a local check only where local checks ran (`importer.ImportCoverage.Covers`) |
| kept `host_not_finished` | the file records no end of the host's scan (a stopped scan) |
| kept `local_checks_not_run` | a local check (a "Local Security Checks" family, plugin type local) on a host the scan did not log in to, or where authentication failed (plugins 21745, 104410, 110385, 117885, 110723, 117886) |
| kept `check_not_run` | the plugin and its family were not in the scan policy |
| kept `seen_later` | the finding was seen after the host's scan (an older file uploaded later) |
| kept `file_incomplete` | the file has no plugin selection or no plugin details, or any file or row of the upload failed, was skipped or filtered (`min_severity`), or went through a mapping |
| kept `needs_verify` | the uploader lacks `findings:verify` |
| kept `guard` | critical or known exploited, a leaked secret, last seen by a platform sensor, still seen by another tool, no record left of who saw it last (sightings are kept for 90 days), stored without a type, a compliance result missing from the file, the organization's closing mode keeps it, or it changed meanwhile |
| proposed | the closing mode asks a person, or the mass-close guard held the close (Ready to close) |

Human sources and branch occurrences are never candidates. A compliance
result is never closed by absence: a `PASSED` result of the same check of the
same benchmark on the same host resolves the open `FAILED` finding (closed
`compliance_passed`); `WARNING` and `ERROR` never resolve it. The benchmark is
the one the file names (`compliance-benchmark-name`). Results of two benchmarks
with one control number share a finding: it closes with the pass that leaves
no benchmark failing on it, in either order, by the recorded check states (an
error or a not-applicable is not a pass). When the failure or the pass names
no benchmark, the finding stays open (kept `guard`). A name that carries a
version is another benchmark after the version changes. When no result of the
finding's benchmark is recorded, nothing closes. To close a finding stored
without a benchmark name, import a file that names the benchmark and shows the
check as failed, then one that shows it as passed, or close it by hand. Check
results are recorded since v0.21.0. A failure in a second benchmark that was
imported before that and not again since is not known: the finding closes when
the benchmark it is stored with passes. When one upload holds a
failed and a passed result of the check, in one file or in several, the failed
one wins. A passed check is not stored as a
finding and is not a sighting of the failure (receipt outcome
`compliance_passed`).

Time ordering (`ingest/observation.go`): each finding of the file carries its
host's scan end (`last_seen_at`). That time is the sighting: a new finding is
stored with it, an existing one keeps the newer of the stored and the file's
time (`GREATEST`, never `NOW()`), and a closed finding reopens only when the
file saw it after it was closed. A close is dated at the host's scan end, so
a later file that still saw the finding reopens it, and an older file never
closes or reopens what a newer one decided. Importing the same file twice
gives the same result.

The receipt's `closing` counts the outcomes (`considered = closed + proposed
+ kept`) and the hosts that did not finish or were not logged in to; the
import result says, for example, "Authentication failed on 2 hosts: local
findings there were not closed". A declared `coverage=full` no longer decides
a file that carries its own coverage; it still applies to the other files of
the upload.

Simplest path: upload the `.nessus` export of a credentialed scan with the
plugin details; the import closes what the scan proves gone and says why the
rest stayed open.

## Recon results (reconFTW directory)

A ZIP whose file names form a reconFTW results directory (`report/report.json`,
`subdomains/`, `webs/`, `hosts/`, `nuclei_output/`, one leading directory
allowed) is detected from its layout (`importer.DetectBundle`) and read as one
unit by `importer.ParseBundle`, not file by file. The route, the dry-run
preview, the async path and the response are the same as for any upload. Bundle
limits (`findingimport.BundleLimits`): 50,000 files listed, 300 read, 256 MiB per
file, 2 GiB in total, 64 KiB per line. Mapping: the reconftw importer page of the ctis repository.

What the platform adds:

- **Partial coverage, always.** A host missing from a later import says nothing
  about whether it still exists. A bundle never closes a finding and never marks
  coverage; a request with `coverage=full` is refused for it. A CI-run upload
  refuses bundles.
- **Scope comes from the organization, not the file.** The importer marks each
  host with `properties.import_scope` relative to the target the file names; the
  import service replaces it from the organization's scope entries
  (`easm.ActiveGate.CoverOf`): `in_target` (covered; an address inside a scope
  CIDR counts), `unknown` (an uncovered address), `outside_target` (anything
  else). A file naming a victim's domain as its target gains nothing. If the scope
  cannot be read every host is a candidate.
- **Hosts outside the scope.** An asset the import creates whose verdict is not
  `in_target` follows the organization's "Review discovered assets first"
  switch (`scope.review_before_inventory`), as discovery does
  (`ingest.holdImportCandidates`, `easm.ScanStamper.HoldImportCandidates`):
  off (the default) it gets a `discovered` attribution record, in the
  inventory with passive checks only; on, or when the setting cannot be read,
  a `candidate` record, out of the inventory until a person confirms or
  rejects it in the attribution review, and findings on it carry the tag
  `candidate` (never hidden). Either way the active-scan gate refuses every
  probe until a scope entry covers it, and assets the organization already
  had are never touched. The file result says which happened
  (`candidates`, `candidates_held`).
- **Endpoints.** The report's `endpoints[]` (source `import`) are admitted only
  under http_service origins the uploader may change (data scope), with the
  tenant's path exclusions applied; query values are never stored.
- **People and credentials.** Everything under `osint/` and the screenshots are
  never opened. The response lists them in `skipped_by_policy`, and every file
  the spec does not know in `unmapped` (both cut at 100 entries with a total).
- **Receipt.** `skipped` on the upload receipt counts the records the parser
  skipped and the files skipped by policy; unmapped paths are in the response only.
- **Source.** Assets carry the source `import:reconftw`.

## Request

Multipart form:

| Part / query | Meaning |
|---|---|
| `file` (up to 10) | An exported file or a ZIP of them |
| `knowledge_base` | The Qualys KnowledgeBase XML; it must come **before** `file`, because the parser needs it first |
| `?dry_run=true` | Preview: parse and count; nothing is written |
| `?format=` | Force the format of a single file, or `mapping:<name or id>[@<version>]` to convert it through an organization's import mapping (always partial coverage; [import-mappings.md](import-mappings.md)) |
| `?min_severity=` | Drop findings below `info`, `low`, `medium`, `high` or `critical` |
| `?coverage=full&asset_id=…` | Declares the upload a complete scan of the named assets (1 to 100) by each file's tool: the open findings of that tool on them that the upload does not report are closed. Needs `findings:status`, `findings:bulk_update` and step-up; not with `min_severity`; every asset must be visible to the uploader ([ingest-receipts.md](ingest-receipts.md#full-coverage-uploads)) |
| `Idempotency-Key` header | 1 to 128 printable ASCII characters: a retry of the same upload returns the first answer (below) |

The format is read from the content (`importer.IsZip`, `importer.Detect` on
the first 64 KiB). The client's `Content-Type` and file name are never used
for anything but a label.

A ZIP is spooled to a private temporary file (removed once the file is read) and
listed with `importer.OpenZip`: at most 50 files, 100 MiB per file, 400 MiB in
all, a decompression ratio of 200, no path traversal, absolute paths, links,
encrypted entries or nested archives. A KnowledgeBase in the archive is paired
with the archive's Qualys detection files.

## Response

A committed upload is stored and imported by the ingest worker
([RFC-122 §6a](../rfcs/RFC-122-ingest-receipts.md)): it answers **202** with
`Location: /api/v1/findings/imports/{id}`, `receipt_id` and `status: queued` as
soon as its parts are stored (sealed per tenant in `ingest_payloads`). The
worker re-resolves the uploader's data scope from the caller recorded at
accept, imports every file as below, finishes the receipt and deletes the
stored parts. `GET /api/v1/findings/imports/{id}/result?wait=10` answers the
state (`queued`, `processing`, `applied`, or `failed` with a fixed
`error_code`) and, once applied, the per-file results below and `receipt`: the
upload's receipt ([ingest-receipts.md](ingest-receipts.md): created, updated
(still detected), reactivated, closed, untouched, skipped, failed). The same
files from the same caller within 10 minutes, without an Idempotency-Key, are
the same upload. A preview answers 200 in the request and has no receipt. `files` has one entry per file: the detected format, the counts (records, assets,
findings by severity, components, VEX statements, skipped), the problems with
their line and column, the source fields the format's spec does not list
(up to 100), the VEX summary and, outside a preview, what ingest changed. A
single file that cannot be read is the preview's error (400, or 413 over a
limit) with the same details; in a committed upload it is that file's error in
the result; inside an archive each file reports its own error.

## Idempotency-Key

A client that may retry (a CI job whose answer was lost) sends
`Idempotency-Key`. The key is kept in Postgres (`idempotency_keys`, migration
003325), hashed, per organization, principal (the user or API key) and
route, for 24 hours:

- the same key with the same request (the query and each part's form name
  and content hash; the multipart boundary and file names do not count)
  replays the first answer with `Idempotent-Replayed: true` and the same
  receipt; nothing is imported again;
- the same key with another request: 422 `IDEMPOTENCY_KEY_REUSED`;
- the same key while the first request runs: 409
  `IDEMPOTENCY_KEY_IN_FLIGHT` with `Retry-After`;
- a failed request releases the key, so a retry runs again;
- when the key store cannot be reached the request is refused with 503
  `IDEMPOTENCY_STORE_UNAVAILABLE` before any file is imported (fail
  closed). A request without a key does not use the store.

A preview ignores the key.

## Rights and isolation

- Gate: `findings:write`, `assets:write` and `assets:import`. Rate limited
  **per organization** (6 per minute, burst 3), not per client address. Body
  limit 110 MiB (a file part up to the body limit, a KnowledgeBase part
  64 MiB); a preview has 10 minutes in the request, and an Idempotency-Key
  claim is held for 15 minutes.
- The report is ingested through
  `ingest.Service` with the uploader's data scope as `Options.Actor`, so a
  restricted uploader only adds findings to existing assets in their scope
  and creates none. Coverage is **partial** unless the upload declares
  `coverage=full` for explicit assets, or a file carries its own coverage (a
  Nessus export, [What a Nessus import closes](#what-a-nessus-import-closes)):
  otherwise an import never closes anything. The file's hosts are narrowed to
  the uploader's visibility, so a host outside it closes nothing. Closing by absence is a verification of a
  fix: it also needs `findings:verify` (without it the file is imported, the
  receipt note is `needs_verify` and nothing closes), and a person who holds it
  is asked for step-up before the upload (not for a preview, and not an API key,
  which cannot re-authenticate); a critical or
  known-exploited finding stays open; and only a finding whose latest sighting
  was an upload closes, never one a platform sensor last saw. When no sighting
  is left (they are kept for 90 days), the finding stays open and the rest of
  the upload still closes.
- The tenant comes from the authenticated request, never from the file.

## VEX documents

A statement names vulnerabilities and products, not assets. Each statement is
matched against the tenant's findings:

- the vulnerability: one of its ids is the finding's CVE, one of its CVEs,
  its rule id or one of its typed vulnerability ids;
- the product: the package URL of the finding's component, version-less when
  the statement gives no version. Statements whose products have no package
  URL (CPE-only, name-only) are counted as `unmatchable`;
- a product with **subcomponents** (an OpenVEX subcomponent, a CSAF
  relationship) is a statement about those components inside that product
  only: the subcomponents are matched only on findings whose asset is named
  like the product (its name, name:version, package URL, or an OCI image's
  `repository_url`). A product that cannot be identified makes the statement
  unmatchable; it is never applied product-wide;
- the candidates are filtered by the uploader's data scope.

Then, outside a preview, the statement is stored on every matched finding
(the `vex_*` columns of migration 001105). A `not_affected` statement never
sets a status itself: a false positive needs a second person, so it creates a
pending false-positive request (the actor `vex`, the statement's justification,
an `approval_requested` timeline entry) that the approval policy routes to
approvers, the same as a VEX statement in a scan report. The request is made
only when all of these hold:

- `INGEST_VEX=enforce`;
- the uploader holds `findings:approve` (the permission a false positive
  needs everywhere else);
- the finding is open and not from a human source (pentest, manual, bug
  bounty, red team).

A finding that already has a pending request, or whose earlier VEX request a
person rejected or canceled, gets none. Otherwise the findings it would
request are counted (`would_close`); the count of requests made is `requested`. One
statement touches at most 5,000 findings.

## Producer record: the upload receipt

Every committed upload (one request, all its files) gets one receipt in
`ingest_receipts` (migration 003308, formerly `finding_imports`; see
[ingest-receipts.md](ingest-receipts.md)) when it is accepted, before
anything is imported: tenant, uploader (`actor_user_id`), the format, the
SHA-256 of the first file name (the names themselves are only in the audit
log), status `queued`; the worker moves it to `processing`
(`markProcessing`). Each file's
ingest adds what it did to the findings (created, still detected, reopened,
skipped, failed) and links each finding to the receipt in
`finding_ingest_actions`; when the request is done the receipt gets the
file-level counts (components, VEX statements stored and requested, what the
parsers skipped, the files that failed), the format (`mixed` for several)
and its status (`completed`, or `failed` when no file was imported or the job was dead-lettered). A
preview writes none. The receipt id is:

- the report id of every file's ingest, so the findings the upload created
  or updated carry it as `scan_id`, as a scan's findings carry the scan;
- stamped on the assets each file created or updated, within the uploader's
  scope, as `assets.import_id` (the last import that wrote the asset);
- returned as `receipt_id` and per file as `import_id`, and listed in the
  audit records.

So everything one upload produced can be found (and purged) by its id. The
receipt is read by `(tenant_id, id)` only. An upload closes findings only
with a declared full scope (above).

## Audit

Every import and every preview is recorded as `asset.imported` with
`source = finding_import`: file names (labels only), formats, counts, VEX
counts and whether the uploader was restricted. File content is never
logged. A VEX document that requested false positives, or would have, adds an
`ingest.vex_applied` or `ingest.vex_dry_run` record listing up to 100 of the
finding ids.

## Threat model

| Threat | Control |
|---|---|
| XXE, entity expansion, external DTD fetch | ctis importer: no internal subset or entity declaration, predefined entities only, external identifiers never read |
| Huge or deeply nested files, many records | body limit; importer limits (100 MiB per file, depth, elements, text, 100,000 findings and assets, 200,000 components, 20,000 statements) |
| ZIP bombs, path traversal, links, nested archives | `importer.OpenZip` limits and refusals; entries are never written under their own names |
| Malformed encodings | UTF-8, US-ASCII and ISO-8859-1 only; invalid UTF-8 refused with its line |
| Cross-tenant write | tenant from the request; every query `tenant_id = $1` first; `TestFindingVEXDocument_DB`, `TestFindingImport_VEXDocument_DB` |
| Out-of-scope write by a restricted member | ingest `Actor`; VEX candidates filtered by the data scope |
| Forged VEX closing findings | operator opt-in (`enforce`) plus `findings:approve` to make the request; the request is pending until another person approves it under the approval policy (the actor `vex` needs one more sign-off); human-source findings never requested; audited with ids |
| A recon directory naming someone else's hosts (or claiming their domain as its target) | scope verdict from the organization's scope entries; uncovered hosts are discovered (passive only) or held as candidates per "Review discovered assets first", never probed until a scope entry covers them; endpoints only under origins the uploader may change |
| A recon directory closing findings | partial coverage by nature; full coverage refused; `closeUncovered` skips bundles; `TestBundle_PartialNeverCloses` |
| People and credential data in a recon directory | `osint/` never opened; `TestBundle_OsintNeverRead` |
| A crafted scan file closing findings | closes only on the file's hosts in the uploader's visibility, of the file's tool, with `findings:verify`, under the guards (critical, known exploited, secrets, sensor sightings, human sources, mass-close guard); a close needs host, check and local-check proof; `TestNessusClose_*_DB` |
| An old file closing or reopening what a newer scan decided | closes and reopens compare the host's scan end with the finding's last sighting and close time; last seen never moves back; `TestNessusClose_TimeOrderingAndIdempotence_DB` |
| A file closing another organization's findings | every statement `tenant_id = $1`; host assets come from the upload's own ingest; `TestNessusClose_TenantAndScopeIsolation_DB` |
| Abuse of the parser | per-organization rate limit; request timeout |
| Credentials or account names in reports | the importers skip the Nessus scan policy and login accounts and redact credentials in scanner output |
