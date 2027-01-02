# Deduplication and identity — current state

> Audit of 2026-10-03 against `develop` at `8422b7b8` (api), sdk-go `main`,
> sensor `main` and ctis `22afe545d848` (the commit the API pins).
> Design and phase plan (with the verified research folded in): [RFC-043](../rfcs/RFC-043-deduplication-and-identity.md).
> Asset identity *design* belongs to [RFC-042](../rfcs/RFC-042-asset-inventory-v2.md);
> this page audits the asset dedup as it ran at the date above.
> Finding provenance: [ADR-004](decisions/004-finding-provenance.md).
> Source-native ids, scores, VEX and identity hints (CTIS 1.4): [finding-source-interop.md](finding-source-interop.md).

Every claim marked **proven** was reproduced on a scratch PostgreSQL 17 database
migrated to `000272`, through the real ingest service
(`ingest.NewService` + the postgres repositories), not a mock. The probes are
listed in [§5](#5-how-the-evidence-was-produced). Claims marked **code** are
read from the cited lines and not reproduced.

## Flow (current code)

Checked against the code of v0.19.1 and develop on 2026-11-05. The audit
sections below are the 2026-10-03 snapshot; where they disagree with this
section, this section is current. Known differences: the version-1 key is
`generateFindingFingerprint` at `processor_findings.go` (not `:689-758`); the
unique index lives in the baseline migration (`001146_baseline.up.sql`, the
`000012` file no longer exists); the insert returns `id, fingerprint,
inserted` and counts only inserted rows as created; on a conflict the
metadata is merged (existing keys win), `work_item_uris` is never taken from
the incoming row, and `occurrence_count` is incremented.

```mermaid
flowchart TD
  F["Finding in a report<br/>(asset_ref resolved to a stored asset)"] --> SP{"Several CVEs?"}
  SP -- yes --> SPL["One finding per CVE"]
  SP -- no --> V1
  SPL --> V1["Version-1 key: netva port and lowest CVE,<br/>or ctis GenerateAuto over rule, location,<br/>package, version, CVE, masked secret.<br/>Producer fingerprint is a hint only"]
  V1 --> ID["Current identity (version 4):<br/>recipe per kind, tool not in the key,<br/>secrets keyed with a per-tenant HMAC,<br/>sha256 of asset, ctis-fp/2 base, qualifiers"]
  ID --> AL["Re-sighting migration: canonical vuln ids,<br/>legacy and former keys,<br/>ResolveFingerprintAliases"]
  AL --> DUP["Same key twice in one report: folded"]
  DUP --> EX{"CheckFingerprintsExist<br/>(tenant_id, fingerprint)"}
  EX -- existing --> HR{"Resolved by a person on an asset<br/>the report may not change?"}
  HR -- yes --> HOLD["Not reopened"]
  HR -- no --> RO["AutoReopenByFingerprintsBatch,<br/>EnrichBatchByFingerprints under row locks"]
  EX -- new --> SUP["Suppression rules applied, enriched"]
  SUP --> INS["CreateBatchWithResult: ON CONFLICT<br/>(tenant_id, fingerprint), RETURNING inserted"]
  INS -- "lost the race" --> RO
  INS -- inserted --> NEW["Created: callbacks fire<br/>for inserted rows only"]
```

- **On a re-sighting** (`Finding.EnrichFrom`): status, resolution and
  assignee never change; description, snippet, recommendation and title take
  the latest value; severity (unless overridden) and CVSS take the highest;
  CVE, rule id, rule name and secret type keep the first value; last seen,
  scan, last-seen tool, branch and commit are always set; first seen and
  `tool_name` never change.
- **Across tools**: the identity does not include the tool, so two tools that
  report the same issue on the same asset land on one finding. Links rather
  than merges are made for issue links, alias collisions and DAST
  correlation.
- **Re-key**: on start, after the asset canonical pass, the server re-keys
  stored findings under an advisory lock in batches of 500
  (`internal/app/refingerprint`, `internal/server/finding_rekey.go`).
- **Isolation**: every lookup and the unique index are per tenant; the
  tenant comes from the stored report row, never the document.

## 1. How a finding gets its identity today

There are **five** producers of a finding fingerprint, and they do not agree
with each other:

| # | Producer | Where | Shape | Inputs |
|---|---|---|---|---|
| F1 | Scanner ingest (CTIS, v1 and v2) | `internal/app/ingest/processor_findings.go:689-758` | 64 hex, `sha256(asset_id ":" base)` (`pkg/domain/vulnerability/fingerprint_composite.go:20`) | `base` = (a) `netva:<port>:<lowest CVE>` for a CVE with no package and no file, else (b) `ctis/fingerprint.GenerateAuto` (`generateFindingFingerprint`). The report's own `Finding.Fingerprint` is never the base: it is a sighting hint only, so an uploader cannot choose which stored finding a different issue lands on |
| F2 | Manual finding create | `internal/app/finding/vulnerability_service.go:693` → `Finding.GenerateFingerprint` (`pkg/domain/vulnerability/finding.go:1803`) | 32 hex | `asset_id ‖ rule_id ‖ file_path ‖ start_line ‖ message`, **no separators** |
| F3 | Pentest finding | `internal/app/compliance/pentest.go:1297`, `:1669` | 64 hex | `pentest:<campaign_id>:<lower(trim(title))>` — **no asset** |
| F4 | Sensor-side (a sighting hint; never the `base` of F1) | sensor `internal/scanners/{trivy,semgrep,nuclei}/parser.go` | various | trivy: `sha256(vulnID:pkg:installedVersion:target)[:16]`; semgrep: semgrep's own fingerprint, else `GenerateSAST(path, rule, startLine)`; nuclei: `sha256(template|host|matched-at|matcher)`; betterleaks/gitleaks: not hex → ignored, F1(b) recomputes |
| F5 | Type strategies | `pkg/domain/vulnerability/fingerprint_strategy.go` (`sast/v1`, `sca/v1`, `secret/v1`, …) | 32 hex | **dead code**: `GenerateFingerprintWithStrategy` has no caller |

The only database guard is `UNIQUE (tenant_id, fingerprint)`
(the findings table in `migrations/001146_baseline.up.sql`). Nothing records which algorithm or
version produced a fingerprint: `partial_fingerprints` holds only
`{"composite/base": …}` (**proven**, probe P15).

**Since RFC-043 item 10 (migrations 000370–000371):** `findings.fingerprint`
stays the current key, and `finding_fingerprints (tenant_id, fingerprint) →
finding_id` holds every key a finding has had. Triggers on `findings` add the
current key on insert and on every re-key, and keep the previous one; a finding
merge (`asset_merge_findings.go`) records the loser's key and moves all its
aliases to the survivor (`finding_fingerprints` is in `findingMergeRefs`).
Ingest resolves incoming keys through `FindingRepository.ResolveFingerprintAliases`
before the existence check, so a former key lands on the finding that carries it
now; the sensor fingerprint check reports a former key as known (except of a
decided finding, "What a decision was made on"). The alias
references `findings (id, tenant_id)`, so it cannot name another tenant's
finding, and every lookup is tenant-scoped. `findings.fingerprint_version` and
`findings.identity_key` exist.

**Since RFC-043 item 11 (identity version 2):** scanner ingest keys a finding
with a server-computed identity tuple (`pkg/domain/vulnerability/identity.go`,
recipes in `identity_recipes.go`, CTIS mapping in
`internal/app/ingest/identity_v2.go`). The tuple is stored in
`findings.identity_key`, `fingerprint_version = 2`, and the fingerprint is
`sha256("v2" 0x1f kind 0x1f (name 0x1e len 0x1e value 0x1f)*)`, so no field
boundary can be moved to forge a collision. Recipes:

| Kind | Tuple | Not in it |
|---|---|---|
| SAST | asset, rule, repo-relative path, then `hash(normalized snippet)` (the snippet, else the producer's `snippetHash/v1` hash of the flagged lines) + logical location + occurrence index of that snippet in the file; without the code, the start line (re-keyed to the code key when a report carries the code) | tool name, engine fingerprints (`primaryLocationLineHash`, `matchBasedId/v1`: hints only), message; line numbers once the code is known |
| SCA | asset, canonical PURL without version (`distro` qualifier only for deb/rpm/apk, D13), canonical vuln id | installed version, manifest path |
| Secret | asset, per-tenant keyed HMAC of the reported (masked) value, repo-relative path | line, the value or its mask |
| DAST | asset, rule (the CVE for a CVE template), method (from a `method` property, the CTIS web location or the recorded request; **GET when the producer does not say**), URL template (lower-case IDNA host, default port dropped, numeric/UUID segments `{id}`, D4), sorted parameter names (query names, the web location's parameter; a header name in lower case), and the weak parameter (place and name) when the producer names it ("What a decision was made on"). A fixed-path detection result (the matched URL is not the scan target in `source_extra.target`, and no parameter was fuzzed) is keyed on the **target**, so a template matching several of its own paths is one finding; a finding keyed on its matched URL before is re-keyed on its next sighting | query values; the matched path of a fixed-path template |
| Network VA | asset, canonical CVE (one finding per CVE, D3; else `rule:<id>`), `port/proto` or `host` | plugin title |
| Misconfig | asset, policy id, resource type/name, path | message |

**Since identity version 3 (CTIS fingerprint recipe v2, RFC-043 §20):** the
tuple above is unchanged; only its hash is. **Version 4** (RFC-043 §21) is
version 3 with a compliance framework written as its CTIS registry token
(`NormalizeComplianceFramework`: `PCI-DSS`, `PCI DSS` -> `pci_dss`, ...);
every other tuple hashes exactly as in version 3. `IdentityVersion` is 4,
stored rows say `fingerprint_version = 4` and `identity_algo = v4/<kind>`. The key is
computed in two steps (`pkg/domain/vulnerability/identity_ctis.go`):

1. base = the CTIS recipe v2 fingerprint (`ctis-fp/2:` + hex SHA-256 of the
   CTIS canonical input: recipe name and parts, each `<byte length>:<bytes>`,
   joined with 0x1F) of the recipe the kind maps to, computed with the ctis
   `fingerprint` package. The asset is not a part.
2. key = hex SHA-256 of the same encoding over `openctem/finding-key/3`, the
   asset, the base and the qualifiers: the tuple fields the CTIS recipe has no
   part for, so version 3 keeps every distinction version 2 made.

| Kind | CTIS recipe and parts | Qualifiers |
|---|---|---|
| SAST with code | `sast-content`: path, rule, logical location, snippet hash | occurrence when not 0 |
| SAST with a line only | `sast`: path, rule, line, `0` | none |
| Secret | `secret`: path, rule (empty for a keyed raw secret), per-tenant keyed HMAC | `anchor=mask`, type, line for a mask key |
| SCA, container image package | `sca`: canonical versionless PURL, vuln id | none |
| Misconfig | `misconfig`: resource type, resource name, policy, path | none |
| DAST | `dast`: rule, origin, path of the URL template, parameter names | method when not GET; the weak parameter when named |
| Network VA | `va`: empty host (the asset scopes it), port (`0` = host), transport, vuln id | none |
| Compliance (new) | `compliance`: framework, control id, path or resource | none |
| Web3 (new) | `web3`: chain id, lower-case address, SWC id or rule, function signature | none |
| Generic (new) | `generic`: rule, path, start line, end line (no message) | none |

The mapping from a version-2 tuple to its version-3 key is injective (tested),
so the re-key never merges what version 2 kept apart, and reversible
(`IdentityKey.AtVersion(2)`), which the down step uses. A test pins the base
to the ctis module's own `V2*` functions for each recipe.

A result no specific recipe covers (a SAST result with neither code nor a
line, a secret without a keyed digest, a finding of no specific kind) takes
the CTIS `generic` recipe when it has a rule id; only a result with no rule id
keeps its version-1 key. The sensor's own fingerprint is kept as the sighting
key `partial_fingerprints["sensor/fingerprint"]` and is never the identity
(D1).

### Long values

A value longer than the platform stores never loses the finding
(`internal/app/ingest/long_values.go`, `pkg/domain/vulnerability/long_text.go`):

- **An address** (URL or file path) is stored whole up to 16 KB. Over that, the
  column holds the first 16 KB, a visible mark and the SHA-256 of the complete
  address; the hash is in the source data, too
  (`complete.location.path.sha256`). The key is made from the complete address
  at ingest. Former keys are matched against the stored form, which holds the
  hash. An asset merge moves the stored key and never reads the address. The
  re-key job leaves a finding with a shortened address alone, because its key
  cannot be made without the complete one: the next sighting re-keys it.
- A CTIS document holds at most 2,048 bytes in `web.url`. The importers leave
  that member out for a longer address and write it to `location.path`. A report
  that puts it in `web.url` is not valid and is refused with an error.
- **A rule id** (255 characters), a correlation id (100), a tool name (100), a
  branch (255) and a resource name (500) are shortened with a mark and a hash
  of the complete value at the end, so two long names stay two. A rule id is
  shortened before anything is keyed; a resource name is keyed whole, and the
  re-key job leaves one that fills its column alone.
- **A link** to the source's viewer (2,000) is left empty: a shortened link is a
  broken one. A CVSS vector over 255 characters is left out of its column and
  stays in the list of scores.
- The complete rule id, correlation id, resource name and link are in the
  finding's source data (`complete.*`), up to 4,096 characters each. A longer one
  is cut there, with a mark.
- **A title and a rule name** are cut at 500 characters with a mark
  (`text_caps.go`); no complete copy is kept.

The receipt counts these findings (`address_shortened`, `value_shortened`), and
those whose complete value was not kept (`complete_value_not_kept`: every
address over 16 KB, and any other value over 4,096 characters).

### Recipe versions and the re-key

- **On server start** the API re-keys stored findings to the current version
  (`refingerprint.Service.RunAll`, `internal/server/finding_rekey.go`): per tenant,
  in batches, under a session advisory lock (one replica at a time), with
  scan auto-resolve paused for the tenant while its run is open. A version-2
  row is re-keyed from its stored tuple alone, only when the tuple reproduces
  the stored key and names the row's asset (`key_mismatch` otherwise). The
  old key stays an alias (trigger), so a late report in the old scheme lands
  on the same finding. CI run sightings (`ci_run_findings`) move to the new
  key in the same transaction. A tenant that completed a run to the current
  version is skipped on later starts, and is not even looked up in the
  findings table (`TenantsToRekey` reads `finding_rekey_runs` first, so a
  start after the upgrade does not scan findings). Each tenant changed gets one
  `findings.refingerprinted` audit entry.
  Every start that held the lock logs one `finding re-key on start
  finished` line (tenants, rekeyed, merged, incomplete, failed): deploy
  verification checks it, and `finding_rekey_runs` shows each tenant's run
  (`status = 'completed'` and `target_version` equal to the current identity
  version for every tenant that had findings; `incomplete=0, failed=false` in
  the log line).
  CI run sightings are found by key through
  `idx_ci_run_findings_tenant_fingerprint`.
- **On a sighting** ingest offers a finding's version-2 key (and the version-2
  forms of its former keys) for adoption, so a finding the start-up run has
  not reached yet is re-keyed in place, never duplicated. For the kinds
  version 3 added (compliance, web3, generic) several stored findings can be
  under old keys that all map to one new key: the first sighting re-keys one,
  and every other one found under an old key in the same or a later report is
  folded into it through the same merge as a collision (`MergeStaleKey`),
  so no finding is left under a key no report matches, where scan
  auto-resolve would close it. The older kinds keep first-sighting-adopts:
  their former keys can be shared by unrelated findings (two secrets with one
  mask). The version matcher
  and the license policy treat a finding still under its version-2 key as the
  same finding: never closed as gone, never created a second time.
- **Collisions** (two stored findings with one new key) merge through the
  finding merge: the earliest-created survives with its triage, the other is a
  tombstone; nothing is deleted.
- **Down** (rollback to a release before version 3): stop the API, run
  `refingerprint -down -apply` with this release's image, then deploy the
  older release. Each version-3 finding goes back to the version-2 key of its
  tuple, or, for a kind version 2 had no recipe for, to its newest older
  alias; merges are not undone. **Caveat:** a finding of a kind version 2 had
  no recipe for (compliance, web3, generic) that was created under version 3
  has no older key; the down step skips it (`no_previous_key`) and it keeps
  its version-3 key, which an earlier release does not match, so it is
  reported again as a new finding after the rollback. Check the `down` report
  for `no_previous_key` before rolling back.
- `exposure_events.fingerprint` is the exposure's own identity
  (`exposure.Fingerprint`), not a finding key: the re-key does not touch it.

Rehearsal on a restored production backup (2026-11-03, 125 live findings):
107 version-2 findings re-keyed, 0 merges, 18 kept (human findings, rows
without an asset or without every recipe input), counts unchanged; second run
no change; down restored every key and version exactly; up again gave the
same keys. Each step took under half a second.

Migration without losing triage: when a scan reports a result whose version-1
key still names a stored finding and no finding holds the version-2 key yet,
that finding is re-keyed in place on that sighting
(`FindingRepository.AdoptFingerprint`); its version-1 key stays an alias. An
asset merge re-keys a version-2 finding by rewriting the `asset` field of its
stored tuple, only when the stored tuple still reproduces the stored key.

Findings a scan does not report again are re-keyed by the re-fingerprint job
(`internal/tools/refingerprintcmd`, shipped in the API image as `/app/refingerprint`;
the API also runs it on start, see "Recipe versions and the re-key"):

```bash
refingerprint                 # dry run, every tenant with older keys (read-only connection)
refingerprint -tenant <id>    # one tenant
refingerprint -apply          # commit; resumable from finding_rekey_runs, idempotent
refingerprint -down -apply    # down step: back to the previous version's keys
refingerprint -json           # machine-readable report
```

An applying run writes one `findings.refingerprinted` entry in each tenant it
changed (counts scanned, re-keyed and merged, the run id, actor `refingerprint`),
so an organization can see why its findings merged or changed ids. A dry run and a
tenant with nothing to change write none.

It recomputes a key only where the row holds every recipe input
(`vulnerability.IdentityFromStored`: SCA with a linked PURL, secrets with a
stored HMAC, misconfig, SAST with a tool anchor); network VA and DAST rows lack
the port or method and are re-keyed on their next sighting. When the new key is
held by another finding of the same asset, the earliest-created survives
through the finding merge; a holder on another asset is reported
(`held_by_other_asset`) and never merged automatically. While an applying run
is open, scan auto-resolve is paused for the tenant (D11); a run with no
progress for 2 hours stops pausing.

**Mark duplicate of (manual merge):** `POST /api/v1/findings/{id}/duplicates`
`{"finding_id": …}` folds a finding into the original `{id}` with the same
`mergeFindingInto` the asset merge uses, in one transaction with both rows
locked and the rules re-checked under the lock
(`FindingRepository.MarkDuplicateOf`, rules in
`vulnerability.CheckMarkDuplicate`): same tenant and data scope (404
otherwise), same asset, neither already a duplicate, no pentest finding, and no
false positive or risk acceptance carried across findings: if either finding
is under such a decision, the other must be under the same one (409
otherwise), whatever the caller's permissions. A merge writes no approval, so
it would otherwise close an open finding under, or carry onto it, a decision
that was approved (or not needed) for a different finding. Request the
decision on the finding itself. The activity on both findings names the user;
the audit log records `finding.duplicate_marked`.

**What a person sees after a merge** (every caller of `mergeFindingInto`; the
reasons are in [figures that agree](../specs/figures-agree.md)):

- The finding that stays takes the stronger status. When it was open and takes
  over an acceptance or a false alarm, it closes on the day of the merge, not on
  the older date of that decision. The acceptance keeps its end date, its approver
  and its approval. It never counts as a fix. A finding already closed as fixed
  keeps its close date.
- It is held for a check ([held findings](held-findings.md)) only when neither of
  the two counted as open. The merge ends its hold when the duplicate was open, and
  brings the hold along when only the duplicate was open and that one was held. Its
  timeline says so (`hold` = `ended` or `taken_over` in the `duplicate_marked` entry).
- The days on which each was counted as open stay as they were: the periods
  (`finding_open_gaps`) stay on the tombstone.

**Why a finding is one (identity explanation):** every keying records the
recipe in `findings.identity_algo` and the NAMES of the key's fields, in recipe
order, in `findings.identity_fields` (migration `003351`, nullable, no
backfill). Recipe names: `v2/<kind>` (`v2/sca`, `v2/sast`, `v2/secret`,
`v2/dast`, `v2/network`, `v2/misconfig`) set by `Finding.SetIdentity`;
`v1/ingest` for the server's version-1 ingest key (F1, also when a
report-chosen key is re-keyed to it); `manual/v1` for a manual finding (F2,
fields `asset, rule, path, line, message`); `pentest/v1` for a pentest finding
(F3, fields `campaign, title`). They are written by the insert, kept by the
re-sighting upsert (a row without them takes the incoming ones only when both
were keyed by the same recipe version), and rewritten with the key by every
re-key (version-2 adoption, former-key adoption, the re-key job, the DAST
repair, an asset merge). A version-2 row keyed before the columns existed is
explained from `identity_key` (`derived: true`); a version-1 row without them
is `legacy: true`. Values (asset id, secret HMAC, path, snippet hash) are never
copied out of `identity_key`.
`GET /api/v1/findings/{id}/identity` (`findings:read`) answers with
`algo`, `version`, `fields`, `derived`, `legacy`, `sources` (the finding's
tool, the tools of the ingest receipts that touched it and the tools of its
merged duplicates, each with its latest sighting, at most 20) and `merged`
(tombstones with `duplicate_of = id`: id, tool, merge time and cause code from
the tombstone's `duplicate_marked` activity, newest first, at most 50). The
finding passes the same check as `GET /findings/{id}` (route guard and
service; 404 otherwise, another tenant 404); each tombstone, and its tool, is
listed only when it is in the caller's data scope (asset scope rows or
assignee, never a hidden program asset), and the response carries no count of
the others. No key, fingerprint, partial fingerprint or secret material is
returned. The finding detail shows it as "Why this is one finding"
(`web/src/features/findings/components/detail/finding-identity-section.tsx`).

### Seen again after a decision

A decided finding (false positive, accepted risk, duplicate) keeps being
sighted and is never dropped. `findings.decision_seen_count` counts those
sightings since the decision and `findings.decision_last_seen_at` holds the
last one (migration `finding_decision_seen_counter`). The three sighting
statements that count `occurrence_count` (the upsert on conflict,
`UpdateScanIDBatchByFingerprints` and the batch enrichment) add one when the
stored status is decided (`decisionSightingSetSQL`,
`internal/infra/postgres/finding_decision_sightings.go`); no extra statement
runs. A trigger (`trg_findings_reset_decision_sightings`) starts the count
again at 0 whenever the status changes into a decided one, so the count
always belongs to the current decision. The finding's API carries
`decision_seen_count` and `decision_last_seen_at`; the finding page shows
"Seen again: 4 times since it was marked not a real issue, last seen 2 days
ago". Decided findings that existed before the migration start at 0.

Known limits: the SAST occurrence index is counted within one report, so twin
snippets split across report chunks can swap; the secret HMAC is over the
masked value the sensor sends (CTIS carries no raw value), so two secrets that
mask alike in one file are one finding.

### What a decision was made on

A code result sent without its code is keyed on its line. Once a report
carries the code, the finding is re-keyed on it and the line key stays an
alias. A line does not say which problem stands on it, so a decision (false
positive, accepted, duplicate) never moves to code it was not made on
(`internal/app/ingest/sast_line_decision.go`):

- **The first result with code** on the line of a decided finding stored
  without code does not take that finding over. It is a new, open finding with
  its own key, and the decision stays where it is. This happens once: from then
  on the code is known and a decision on the new finding holds for that code.
- **A result without code** whose line key is an alias of a decided finding
  keyed on its code does not follow the alias. It becomes a finding of its
  own, open. That finding then holds the line key, so the next such result
  lands on it: a scanner that leaves the code out now and then costs one
  extra finding, once.
- **A result with other code** that an old key of a decided finding leads to
  (the oldest keys name the line, not the code) is a new, open finding, too.
- **The fingerprint check** a sensor asks before sending does not report a
  former key of a decided, code-keyed finding as known, so the result is sent.

**Secrets** follow the same rule. A mask is not the secret, and two secrets of
one file can have the same mask. A decision made on a finding known by its mask
never moves to a result with the keyed hash of the value, and a result with the
mask only does not reach a decided finding keyed on a hash. Each opens a linked
finding, once. The timeline and the log never show the mask or the hash.

**Web findings** name their weak parameter in the key when the producer does
(`parameter`, place and name: `query:id`; a header name in lower case). Two weak
parameters of one address are two findings. A finding stored before that is
keyed on the names of all parameters of the address:

- Decided, and the address has one parameter: the only result of the report for
  that address takes the finding over when the same place and name are stored
  with it. The decision stays.
- Decided otherwise: each result that names a parameter is a new, open finding,
  linked to the decided one. With two names nothing says which was judged; the
  stored name may come from a later report.
- Not decided: the result with the stored place and name takes the finding,
  with its ticket and owner. When no name is stored, the first result does. A
  result for another parameter opens on its own and the finding waits.
- A result that names no parameter does not reach a finding decided on one: it
  opens a finding of its own, once. So two tools of which only one names the
  parameter can give one open finding more, linked to the decided one. It lands
  on an open finding as before.

An undecided finding is re-keyed and found through its aliases as before. The
new and the decided finding each get a `linked` timeline entry naming the
other. No stored key changes. The stored findings are read only when a stored
finding holds one of the former keys of a result, so an ordinary upload runs no
extra statement. When that read fails, nothing of the findings is stored and
the report runs again.

A result with code on another line than the decided one has no key in common
with it: it is a new finding and gets no link. The same goes for two web
findings that both name their parameter.

Known limit: a decision on a finding that never had code is a decision on its
line. A different problem reported there without code still lands on it.

Known limit: a finding still stored under a key older than the identity tuple
(`identity_key` empty; the re-key on start leaves few) takes its new key on the
next sighting without this check.

### Twin snippets in diff and partial scans

The occurrence index is only meaningful when a report holds every copy of a
snippet. A pull request scan run against its merge base (CTIS
`coverage_type: incremental`) reports only the results the change added, so a
new copy of a snippet the default branch already has would get occurrence 0:
the stored copy's key. If that copy is marked a false positive, accepted or a
duplicate, the new result would be hidden from the job's output and left out
of the gate, and its sighting would land on the other copy's decision.

Ingest guards against it (`internal/app/ingest/sast_twin_guard.go`). For a
report that is not a full scan of the default branch (a `full` claim on
another branch is read as `partial`), a snippet group (asset, rule, path,
code, logical location) is ambiguous when

- the tenant holds more live copies of it than the report carries (live: not
  resolved, and seen on a branch that counts, so a copy only a pull request
  has seen does not count); the report saw only some copies, so its ordinals
  may name other ones; or
- the report is incremental and one of its keys names a live copy: a scan
  against the merge base never reports a result the base already has, so the
  result is a new copy.

Each result of an ambiguous group takes the occurrence after the highest
stored copy (any status) plus its own ordinal, so it never lands on a stored
copy. It is a new finding: shown to the job, judged as new by the gate (it is
not open on the base branch), and branch-only until a counting branch sees
it. When the copy was added after the existing ones, the next full scan of the
default branch computes the same key and the finding carries on with its
triage. The lookup is one tenant-scoped read per batch on the
`(tenant_id, fingerprint)` unique index, plus a probe of 16 further ordinals
for each group that has a stored copy (at most 256). A lookup failure
stores nothing of the findings: the report runs again, and after the last
attempt it has failed. A decision made on a pull request still holds
on its next push: that copy is branch-only, so it is not live. A partial scan
that is not marked incremental and reports the only copy cannot be told apart
from a re-sighting; the CI runner marks its merge-base scans incremental. The
replacement of the ordinal by a key from the code around the snippet
(identity version 5) is planned.

CTIS producer fields and identity (coordinated with the CTIS review):

- **Producer fingerprints (Q8, D1):** a finding with a version-2 recipe never
  takes its identity from `Finding.Fingerprint`; the value is kept as the
  sighting key `partial_fingerprints["sensor/fingerprint"]`. Only kinds
  without a recipe (compliance, web3, a generic finding without a location)
  still use the version-1 key, which can include it.
- **Network transport:** the version-2 network recipe keys on `port/proto`
  (`tcp` when absent) for CVE and non-CVE findings alike, so the version-1
  split between `netva:` (no transport) and `netport:` (transport) is gone.
- **SARIF paths (Q2):** `NormalizeRepoPath` drops any `file:` scheme form and
  percent-decoding (once, only when no `%` is left, so it stays idempotent).
  `uriBaseId` is not resolved: an absolute runner path stays absolute.
- **SARIF secrets (Q1):** while `ctis.FromSARIF` leaves `secret.masked_value`
  empty, such a secret has no keyed HMAC and keeps its version-1 key; once
  CTIS sets it, the next sighting re-keys the finding to its version-2 key in
  place (`AdoptFingerprint`), with its triage. No separate migration.
- **Ready for CTIS 1.4 (P4, P5):** a producer `fingerprint_recipe` and
  `fingerprint_aliases[]` would be sighting keys and alias candidates, never
  the identity; a producer `secret.hash` would replace the masked value as
  the input of the server-keyed HMAC (`identity_v2_apply.go`, where the
  secret input is chosen), so the server key stays the only key.

What `ctis/fingerprint.GenerateAuto` keys on, per detected type
(`ctis/fingerprint/fingerprint.go:112-213`, `DetectType` `:435-472`), given the
fields the API fills in (`processor_findings.go:706-748`):

| Detected type | Key | Consequence |
|---|---|---|
| `sca` (package + CVE) | package, **installed version**, vuln id | A still-vulnerable version bump is a new finding |
| `secret` (masked value) | path, rule, **start line**, `sha256(masked)[:16]` | Moving the line is a new finding; two secrets that mask alike on one line merge |
| `misconfig` | resource type, resource name, rule, path | — |
| `sast` (path + rule + line) | path (lower-cased), rule, **start line, end line** | Any code inserted above is a new finding |
| `generic` (everything else, incl. DAST without a sensor fingerprint) | rule, path, lines, **message** | Same rule on two URLs with the same title merges; a reworded message splits |

The API never sets `Snippet`, `LogicalLocation`, `TargetHost`, `TargetPath`,
`Parameter` or `ImageTarget`, so the line-independent `sast-content` recipe and
the `dast` / `container` recipes are unreachable from ingest.

### Canonical vulnerability ids

Design: [RFC-043 §17.2](../rfcs/RFC-043-deduplication-and-identity.md#172-canonicalisation-before-keying).
Two tools often name one vulnerability differently (`GHSA-35jh-r3h4-6jhm`,
`CVE-2021-23337`). Before an SCA, network or DAST finding is keyed:

- **Its own ids first.** A finding that names a CVE keys on it. The other
  CVEs among its CTIS typed ids join `cve_ids`, and a network or SCA finding
  that names several CVEs becomes one finding per CVE (decisions D3, D20);
  the copy for the CVE it was keyed on keeps its key and triage.
- **Feed aliases.** A finding that names no CVE, only advisory ids (its rule
  id or typed ids: GHSA, PYSEC-, GO-, RUSTSEC-, …), is keyed on the CVE the
  signed feed ties them to (`vuln_id_aliases`, filled by the bundle importer;
  see vulnerability-matching.md), only when every id it names that the feed
  knows leads to the **same single** CVE. Its `cve_id` is set to it.
  Otherwise it keeps its advisory key, so an over-broad advisory never fuses
  two CVEs. A report's own ids decide only that report's key: an alias one
  report asserts is never applied to another finding.
- **Stored findings keep their triage.** The key the finding had (on the
  advisory) is a former key: on its next sighting a finding stored under it
  takes the CVE key in place (its old key stays an alias). When another
  live finding of the asset already holds the CVE key, nothing is merged:
  the two are linked as the same issue (rule `vuln_alias`, see below), each
  keeping its status and decisions (`internal/app/ingest/vuln_alias.go`).
  The advisory tool's report now lands on the CVE finding, so the advisory
  finding, while open, takes that sighting too (scan, tool and time, never a
  status): coverage auto-resolve does not close it as fixed while its tool
  still reports the vulnerability.
- **Without a new sighting.** `refingerprint -vuln-aliases [-tenant <id>]
  [-apply]` rewrites only the vulnerability field of each stored tuple
  (`vuln` for SCA and network, `rule` for DAST), re-keys in place when the
  CVE key is free, links otherwise; dry run by default, idempotent, one
  `findings.refingerprinted` audit entry per tenant it changed
  (`internal/infra/postgres/finding_alias_rekey.go`).

Until the feed publishes the map, `vuln_id_aliases` is empty and keys are
unchanged; the feed status shows whether a map was applied.

### Same issue across tools (links)

Design: [RFC-043 §17](../rfcs/RFC-043-deduplication-and-identity.md#17-cross-tool-deduplication-amendment-2026-10-23).
Findings that different tools (or rules) report for one issue, on a strong
signal that is not an identity, are **linked**, not merged: they form a group
shown on each finding ("Same issue in other tools") and counted once in the
dashboard facts, while each keeps its own status, severity, SLA, ticket, task
and approvals.

| Rule | Linked when | Never linked |
|---|---|---|
| `sast_overlap` | same asset and repository path, different rule ids, overlapping line ranges, a shared CWE (`CWE-89`, `cwe-089` and `89` are one) | across assets (a monorepo split into two assets), the same rule, another CWE on the line, disjoint lines |
| `secret_value` | the same per-tenant keyed hash of the raw secret, in another file or repository | a secret known only by its mask; another tenant. CI-hashed secrets link within one repository (the CI key is per repository) |
| `vuln_alias` | a finding still stored under its advisory key while another finding of the asset holds the CVE key the feed gives it | across assets; decided when keys change, not released on a sighting |
| `vuln_asset` | the same canonical CVE on the same asset from different techniques (a version match, a template check, a network scanner import, a package inventory), with agreeing ports (`443/tcp` equals `443/tcp`; a host-level finding agrees with any port) | another asset, another port or CVE, two findings of one kind at one place, a pentest finding |
| `dast_scheme` | the same DAST check (rule and method) at the same host, path template and parameter names (and weak parameter, when named) on the same asset, over http and over https on the default ports ([RFC-043 §19](../rfcs/RFC-043-deduplication-and-identity.md#19-scheme-links-amendment-2026-10-30)); each scheme stays its own finding | an explicit port, another asset, another rule, method, path or parameter names, a pentest finding |
| `dast_same_check` | two nuclei templates of one same-check family (see below) at the same URL template, method and parameter names on the same asset, such as `robots-txt` and `robots-txt-endpoint`, which both request `/robots.txt` | a template in no family, two families, another URL, method or parameter names, another asset or tenant, another tool's rule with the same name, a pentest finding |

How it runs:

- **Keys.** After an ingest batch is stored (step 11 of
  `FindingProcessor.processBatch`, `internal/app/ingest/issue_links.go`), the
  batch's version-2 SAST, secret and DAST findings and its network and SCA findings with a CVE get their link keys
  (`pkg/domain/issuelink.Keys`) in `finding_link_keys`: a hash of (asset,
  path, CWE) with the line range per CWE, a hash of the secret's keyed
  hash, a hash of (asset, CVE) with the port or `host` as the locator, or a
  hash of (asset, rule, method, host and path, parameter names) with the
  scheme as the locator, or a hash of (asset, same-check family, method,
  URL template, parameter names) with a short hash of the template id as the
  locator. Keys are never returned by the API.
- **Groups.** One indexed lookup finds the other holders of the batch's keys;
  `issuelink.PlanLinks` decides the links. A group is a star around its
  primary (the earliest-created finding when it formed); a finding joins the
  group of the secret it shares, but a SAST group only by overlapping its
  primary (line overlap is not transitive, so a wide range never chains two
  separate issues into one group); two groups are never fused. Caps: a key
  held by more than 200 findings links nothing, a group has at most 50
  members. Derivation runs under a per-tenant transaction lock
  (`FindingIssueLinkRepository`, `internal/infra/postgres/finding_issue_link_repository.go`).
- **Release and unlink.** A link whose signal no longer holds (the code
  moved) is released on the next sighting. `DELETE
  /api/v1/findings/{id}/issue-links/{other}` (`findings:triage`, both
  findings in the caller's data scope) ends a link as `unlinked`: the pair is
  never linked again automatically; both timelines get `issue_unlinked` and
  the audit log `finding.issue_unlinked`. A timeline entry names the other
  finding only when both are on one asset: a link across repositories (one
  secret in two) writes no `issue_linked` entry, and its unlink entries name
  no id, so a viewer of one repository never learns that another holds the
  same secret.
- **Technique links** ([RFC-043 §18](../rfcs/RFC-043-deduplication-and-identity.md#18-technique-links-on-one-asset-amendment-2026-10-27)).
  The matcher calls the same derivation after it creates findings. The
  earliest finding is the original and is never demoted. An open template
  check or network scanner report in the group confirms its version match
  (`metadata.version_match.confirmed_by`): the "potential" P2 cap is lifted
  and the finding counts on the attack path. A member that joins an open
  original raises no second "new finding" notification (a higher severity
  still does). `refingerprint -links` backfills it (dry run, then `-apply`).
- **Same-check families.** Two templates that test the same thing (they
  request the same path and match the same answer) gave two findings for one
  fact, because a DAST identity includes the template. Merging them would
  make a finding's identity depend on mutable content, so they are linked
  instead: each finding keeps its own history and evidence, the original's
  timeline records the other template ("Also found by the check ..."), the
  group raises one notification and is counted once. A family is curated
  content, never inferred: the `families` list of the template facts pack
  ([template-facts.md](template-facts.md)), with a required reason. A
  template is in at most one family (the linter and `Compile` refuse
  otherwise), and the templates of one family are routed alike by the info
  mapping (a test checks the shipped pack). Families apply to nuclei
  findings only (the rule is a template id). Removing a template from a
  family releases its links on the next sighting. `refingerprint -links`
  links the pairs stored before (dry run, then `-apply`); it reads the
  families of the embedded pack.
- **Path tree.** The web path tree and the endpoint drawer
  (`GET /api/v1/assets/{id}/web-paths`) show a same-check group as one item:
  a member whose original is open on the asset is left out of the counts and
  the list, and the original carries the group's worst severity and the
  titles of the other checks (`also_found_by`). Both reads compute the
  groups from the findings the reader may see, so an embargoed finding never
  lends its title or severity, and a visible member of an embargoed original
  is listed on its own.
- **Reading.** `GET /api/v1/findings/{id}/issue-links` (`findings:read`)
  lists the members the caller may see, the primary first, with the rule and
  the field names it compared; a member on an asset outside the caller's
  scope is neither listed nor counted.
- **Dashboard facts.** `dash_recompute_asset` (migration
  `003366_finding_issue_links`) skips a linked member when another finding
  of its group on the same asset, in the same state, is at least as severe
  and as urgent (the primary first, then the earliest), so counting once
  never hides a higher severity or priority. A link or unlink marks both
  assets dirty.
- **Finding merge.** Keys and links stay on the tombstone (tombstones are
  never candidates); the survivor's are derived again on its next sighting.
- **Existing findings.** `refingerprint -links [-tenant <id>] [-apply]`
  derives keys and links of stored findings (dry run by default: counts what
  it would link; idempotent).

### 1.1 The write path

`FindingProcessor.processBatch` (`processor_findings.go:213-640`) is
**check-then-write**:

1. `CheckFingerprintsExist` (`:323`, a plain `SELECT … IN (…)`,
   `finding_repository.go:1489`).
2. Existing → `AutoReopenByFingerprintsBatch` (`:373`) then
   `EnrichBatchByFingerprints` (`:545`), which **loads the rows, merges in Go
   (`Finding.EnrichFrom`, `finding.go:2857`) and writes every column back**
   (`finding_repository.go:3776-3866`) — a read-modify-write with no lock and no
   version check.
3. New → `CreateBatchWithResult` (`:412`), a multi-row
   `INSERT … ON CONFLICT (tenant_id, fingerprint) DO UPDATE` (`finding_repository.go:518-610`)
   that has **no `RETURNING`** and counts every row as created (`:376`, `:387`).
4. Post-insert hooks run on the in-memory `newFindings` (created callback `:495`,
   assignment, remediation keys, exposure bridge, suppression audit).

### 1.2 Concurrent uploads

Many pipelines, sensors and tools upload at once, often the same findings (CI
re-runs, matrix jobs). The batched writes are deadlock-safe:

- **One lock order.** Every batched write takes its row locks in one stable order:
  assets by `(tenant, name)` (`UpsertBatch`), and findings rows by fingerprint
  in byte order (Go's string `<`, SQL `fingerprint COLLATE "C"`;
  `finding_lock_order.go`). Fingerprint, because the upsert of new findings
  (`CreateBatchWithResult`) can order only by what it has before the rows exist:
  its `ON CONFLICT DO UPDATE` branch locks the rows another upload inserted first
  in the order of its sorted `VALUES` list. Every other batched writer of findings
  locks its rows in a CTE first (`SELECT ... ORDER BY fingerprint COLLATE "C"
  FOR NO KEY UPDATE`) and then updates only rows it holds: enrichment, the
  sighting update, auto-reopen, snippets, interop data, scanner output, branch
  backfill, a person's bulk status move, the finding-priority pass (class and
  version stamp) and the known-exploited mark. A remediation task write (create, add, move, split, merge,
  accept, auto-join) and marking a duplicate lock their findings in the same
  order, all in one statement (`lockFindingsInTx`). A merge folds oldest first,
  so it locks everything it will write before that, in this order: an asset
  merge the findings of the merged assets and the findings that hold their new
  keys (`lockMergedFindings`), a location merge the group, its undo the two
  findings. The fix (action) row is locked before the findings, by creating a
  task and by accepting a suggestion alike. Branch occurrences are upserted in `(fingerprint, branch)`
  order. A writer that locked by id or in report order deadlocked with the
  upsert: Postgres aborted one of them (`40P01`) and the best-effort writers
  dropped their rows with only a warning. Concurrent writers of the same rows
  now queue instead.
- **Enrichment under the lock.** `EnrichBatchByFingerprints` locks the stored rows,
  reads them, merges each sighting (`Finding.EnrichFrom`) and writes them in one
  transaction, so no writer can change a row between the read and the write. The
  `row_version` predicate stays as a guard. Before this, every concurrent writer
  but one lost the optimistic race, ran out of retries and fell back to a
  sighting-only update.
- **Bounded retry on conflict.** A deadlock (`40P01`) or serialization failure
  (`40001`) that still happens, for example through a trigger or another code path,
  rolls back only that statement or transaction. It runs again, up to 5 times
  with jittered exponential back-off from 20 ms (`write_retry.go`). It never drops
  to the per-row fallback, which would meet the same conflict row by row. An asset
  merge reads its findings before and after it locks them: a key that changes
  between the two reads is not locked in advance and is covered by this retry.
- **One sighting per report.** When enrichment fails partway, only the findings it
  did not write get the sighting-only fallback (`vulnerability.EnrichIncompleteError`),
  so no finding is counted or rewritten twice.

Measured with the research/241 harness (20 concurrent uploads of the same 500
findings to one repository, 3 rounds): before, 7–30 deadlocks per round, 9–17 of
20 uploads with errors, and 3,000 of 10,000 sightings recorded in one round.
After, 0 deadlocks, 0 uploads with errors, and every sighting recorded
(`tests/integration/ingest_concurrent_resighting_test.go`). The database's own
deadlock counter stays at 0 with concurrent uploads, priority stamps and bulk
status moves on the same findings (`tests/integration/ingest_lock_order_test.go`).

A write of branch occurrences that still fails is reported in the upload's
errors, and the occurrence sweep of that scan is skipped, so the findings it
saw are never marked as gone from the branch.

## 2. Entity table

Status: **OK** works as intended · **PARTIAL** works for the common case with a
known hole · **BROKEN** produces wrong data today · **MISSING** no dedup at all.

### 2.1 Findings

Rows below that name an F4 shape as the identity were measured when the
sensor's fingerprint was still the base. The server now computes the base
(F1); an F4 shape only feeds the sighting hint, so those rows need a re-run
before they are read as current.

| Entity | Current identity | Status | Evidence | Proven failure |
|---|---|---|---|---|
| Findings, all kinds — concurrent ingest | F1 + `UNIQUE(tenant_id, fingerprint)`; check-then-write | **BROKEN** | `processor_findings.go:323,412`; `finding_repository.go:376,387,518` | **P1:** 12 concurrent ingests of one new finding → 1 row but `FindingsCreated` = 2, so the created callback (notifications, workflows, assignment, exposure bridge) fires for a finding ID **that does not exist** (`returned_id_exists=false`, P1b) |
| Findings — ON CONFLICT update set | `findingUpsertConflictSQL` | **BROKEN** | `finding_repository.go:543` `metadata = EXCLUDED.metadata`, `:564` `work_item_uris = EXCLUDED.work_item_uris` | **P1b:** a collision wipes the ticket link (`work_item_uris` `{X-1}` → `{}`) and the metadata (`{"user_note":…}` → `{}`); status survives |
| Findings — re-sighting counter | `occurrence_count` | **BROKEN** | enrich path writes the loaded value back (`finding_repository.go:3908`); only the upsert path increments (`:558`) | **P8:** the same finding sent twice → `occurrence_count = 1`; **P1:** 12 sightings → 2 |
| Findings — duplicate inside one report | in-memory batch | **PARTIAL** | `insertChunk` fails on a double row, falls back per row (`finding_repository.go:403-405`) | **P7:** two identical findings in one report → 1 row, `FindingsCreated = 2` |
| SAST (semgrep OSS, CodeQL without `fingerprints`, any SARIF) | F4 semgrep fallback `GenerateSAST(path, rule, line)` or F1(b) `sast` | **BROKEN** | sensor `semgrep/parser.go:132-136` (semgrep OSS returns `"requires login"`); `fingerprint.go:116-124` | **P4:** a finding marked false positive at line 42 reappears as a **new** finding at line 45 when 3 lines are inserted above; the FP row is auto-resolved |
| SCA (trivy via sensor) | F4 trivy: vuln, pkg, **installed version**, target | **PARTIAL** | sensor `trivy/parser.go:165,475-479` | version in key: see next row (same shape) |
| SCA (no sensor fingerprint) | F1(b) `sca`: pkg, **version**, vuln | **BROKEN** | `fingerprint.go:138-145` | **P5:** bumping lodash 4.17.15 → 4.17.20 (still vulnerable) creates a new finding; the in-progress row with its Jira link is auto-resolved. Two manifests (`web/`, `web/package-lock.json`) collapse into one finding with one path |
| Container image vulns | trivy F4 (`target` = image ref incl. tag) | **PARTIAL** | `trivy/parser.go:165`; `container` recipe unreachable (§1) | a re-tag (`app:1.2` → `app:1.3`) of the same digest is a new set of findings (**code**) |
| Secrets (betterleaks/gitleaks) | F1(b) `secret`: path, rule, **line**, `sha256(masked)` | **BROKEN** | betterleaks fingerprint is not hex (`sensor/.../betterleaks/parser.go:129-133`) → ignored; mask is first3 + `****` + last3 (`sdk-go/pkg/core/utils.go:137-142`) | **P12:** moving the secret 6 lines down is a new finding (old auto-resolved); two different secrets that mask alike on one line are one finding. #849 adds an HMAC `secret_fingerprint` but does not change the key (§3) |
| Secrets (trivy) | F4 trivy: rule, target, **line**, `Match` | **PARTIAL** | `trivy/parser.go:359` | line in key (**code**) |
| DAST / nuclei via sensor | F4 nuclei: template, host, **matched-at (full URL incl. query)**, matcher | **PARTIAL** | `nuclei/parser.go:330-341` | `?id=1` vs `?id=2` are two findings; host not normalized (**code**) |
| DAST without sensor fingerprint (imports, other tools) | F1(b) `generic`: rule + title | **BROKEN** | `TargetHost/Path` never set (§1) | **P6:** the same template on `/a/.git/config` and `/b/.git/config` → **1** finding |
| Network VA (Nessus/Tenable/Qualys) | F1(b) `netva:<port>:<lowest CVE>` | **PARTIAL** | `processor_findings.go:697-705,770-800` | **P15:** same CVE + same port from Nessus and Qualys → 1 (OK). **P2:** a plugin that lists two CVEs keys on the lexically lowest one (`CVE-2023-39325`), the single-CVE scanner on `CVE-2023-44487` → 2 findings; port 443 vs host-level → 2 |
| Same CVE, same asset, different technique (trivy package vs Tenable host) | none | **MISSING** | different recipes by design | **P2:** 4 findings for one CVE on one host (nessus:443, qualys host-level, qualys multi-CVE, trivy package). No correlation key links them |
| Cross-tool merged row lifecycle | the former `AutoResolveStale*` (removed) keyed on `tool_name` (first writer) + `scan_id` (last writer) | **BROKEN** | `finding_repository.go:3217-3300`, `service.go:417`; ADR-004 §"Related" | **P11:** trivy creates, grype re-sees, trivy's next full scan misses it → **resolved** although grype still reports it (it reopens on grype's next scan: flapping) |
| Misconfig / IaC (trivy config, checkov via SARIF) | F4 trivy `ID:Target:Type:Message`; SARIF → F1(b) | **PARTIAL** | `trivy/parser.go:270`; message in key | reworded message → new finding (**code**). trivy emits an empty `ctis.Finding{}` for PASS results (`trivy/parser.go:266-268`, appended at `:93-96`) |
| Cloud (CSPM) | F1(b) `misconfig` / `generic` | **PARTIAL** | ARN-named assets collapse (asset table, P17) | findings of two EC2 instances land on one asset (**proven** at the asset layer) |
| Pentest manual findings | F3 `campaign + title` | **BROKEN** | `pentest.go:1297,1669`; `Create` maps the unique violation to `FindingAlreadyExists` (`finding_repository.go:127-129`) | two "Reflected XSS" findings on two assets in one campaign cannot both be filed; editing a title does not change the fingerprint (**code**) |
| Manual findings | F2 | **PARTIAL** | `finding.go:1803-1813` | **P13:** `(rule=a, file=b1, line=2)` and `(rule=a, file=b, line=12)` hash identically. F2 and F1 never match, so a manual finding never dedups against a scanner finding |
| SARIF ingest | sdk-go `FromSARIF` uses `result.fingerprints` (lowest key) | **PARTIAL** | `sdk-go/pkg/ctis/sarif.go:321,335-352`; `partialFingerprints` not parsed (`:86-100`) | CodeQL emits `partialFingerprints` (`primaryLocationLineHash`), so its line-stable hash is thrown away and F1(b) `sast` keys on lines (**code**) |
| CTIS with a sensor fingerprint | a sighting hint only; the server computes the base (`generateFindingFingerprint`) | **OK** | `processor_findings.go:generateFindingFingerprint` | a sensor no longer controls which finding its report merges into |
| Validation evidence | append-only `validation_evidence` | **PARTIAL** | `migrations/000178:8-30` (no unique key) | a re-POST of the same evidence is a second row (**code**). Cascades away with the finding (§2.4) |
| Retest results | `pentest_retests`; RFC-039 (#867/#881, open) | see §3 | — | — |
| Manual "duplicate" link | `findings.duplicate_of` | **MISSING** | column exists (`000012:96`), `MarkAsDuplicate` (`finding.go:1757`) has **no caller**, `Update` does not write the column | a user can set status `duplicate` but never say of what |

### 2.2 Vulnerabilities, components, catalog

| Entity | Current identity | Status | Evidence | Proven failure |
|---|---|---|---|---|
| Vulnerability catalog | `vulnerabilities.cve_id UNIQUE` (`000011:9`) | **PARTIAL** | concurrent first sighting from 8 reports → 1 row (**P16**, OK) | GHSA-only ids never reach the catalog; `aliases TEXT[]` exists and nothing reads it for identity |
| `findings.cve_id` | copied from the report | **BROKEN** | no case normalization on the finding column | **P14:** `cve-2099-0001` is stored lower-case on the finding while the catalog row is `CVE-2099-0001` |
| Components, asset components | see §2.5 | | | |

### 2.3 Assets

The only unique key on `assets` is `(tenant_id, name)`
(the assets table in `migrations/001146_baseline.up.sql`) — **`asset_type` is not part of it**.
Names are normalized by `pkg/domain/asset/normalize.go` at construction
(`entity.go:117`). Ingest upserts with
`INSERT … ON CONFLICT (tenant_id, name) DO UPDATE … RETURNING` (`asset_repository.go:1439-1482`),
so concurrent ingests of one normalized name are safe (**P1:** 12 concurrent
ingests → 1 asset). Every row written after the upsert in the same transaction
uses the id the upsert returned for the name, never the in-memory id of the
asset the report built: when two uploads create the same new repository at once,
the loser's in-memory id names no row. The repository extension
(`asset_repositories`, `ensureRepositoryExtensions`) is keyed that way, so the
losing upload attaches its findings to the stored repository instead of failing
the foreign key and dropping the upload (research/241 L7: 20 concurrent uploads
to one new repository, 2–7 failed before, 0 after;
`tests/integration/ingest_repository_race_test.go`). Strong identifiers (RFC-028) live in `asset_identifiers`
with `UNIQUE (tenant_id, kind, value) WHERE strong` (`000243:30-31`).

| Asset type | Normalization | Status | Proven failure (P3 / P17) |
|---|---|---|---|
| domain / subdomain | lower-case, trailing/leading dot, scheme/port/path strip (`normalize.go:110-123`) | **PARTIAL** | `Example.COM.` = `example.com` (OK). `bücher.example` ≠ `xn--bcher-kva.example` (no IDNA). `*.wild.example` is its own asset; CT strips `*.` (`certmonitor/service.go:740-749`) but `NormalizeName` keeps it — two rules for one name |
| ip_address | `net.ParseIP`, IPv4-mapped → v4, RFC 5952 (`normalize.go:151-183`) | **PARTIAL** | IPv6 and `::ffff:` forms OK. `010.000.000.001` is stored raw (ParseIP rejects it) next to `10.0.0.1` → 2 assets; DNS-derived IPs are looked up raw (`processor_assets.go:1062-1097`) |
| host | `normalizeHostName` (`normalize.go:129-146`) | **PARTIAL** | case + trailing dot OK. `[2001:db8::1]` keeps its brackets |
| any type — cross-type | key has no type | **BROKEN** | host `collide.example.com` ingested after domain `collide.example.com` → **absorbed into the domain row** (1 row, type domain). A website without a scheme lands on the domain too |
| http_service / discovered_url | constructor normalizes with `subType=""` (`processor_assets.go:1664` → `entity.go:117`), lookup with the real sub-type (`:389`) | **BROKEN** | `https://api.example.com`, `…:443`, `HTTPS://API.example.com/` → **3 assets** named `https:::api.example.com`, `https:::api.example.com:443`, `https:::api.example.com:` |
| website / application / api | `normalizeURL` (`normalize.go:260-291`) | **PARTIAL** | `https://Shop.Example.com:443/` = `https://shop.example.com` (OK). `example.com` ≠ `https://example.com`; trailing dot in the host not stripped |
| repository | `normalizeRepoName` (`normalize.go:302-335`) | **PARTIAL** | ssh vs https, `.git`, case → OK. `…/tool.git/` → `github.com/acme/tool.git` ≠ `github.com/acme/tool` (strip order). SCM import names repos `org/repo` without host (`integration/repo_import.go:176-200`) → never matches CI ingest's `github.com/org/repo` (**code**) |
| container image | `ToLower` only (`normalize.go:54-55`) | **BROKEN** | `nginx:1.25` ≠ `docker.io/library/nginx:1.25`; no digest identity |
| cloud compute / serverless | routed to the **DNS** normalizer (`value_objects.go:98-99`), which cuts at the first `/` | **BROKEN** | `arn:aws:ec2:…:instance/i-0aaa` and `…/i-0bbb` → **one** asset `arn:aws:ec2:us-east-1:123456789012:instance` (a wrong merge: two machines' findings mix) |
| s3 bucket | ingest does not know `s3_bucket` → `unclassified`, raw name | **BROKEN** | `s3://my-bucket` ≠ `my-bucket.s3.amazonaws.com` → 2 assets |
| certificate | CN or fingerprint (`normalize.go:340-368`) | **PARTIAL** | `SHA256:AB:…` vs `AB:…` → 2 assets; different certs with one CN collapse; correlator matches the raw fingerprint property (`correlator.go:340-349`) (**code**) |
| service (host:port) | `normalizePortIdentifier` (`normalize.go:203-255`) | **PARTIAL** | port not parsed: `:0443` ≠ `:443`; unbracketed IPv6 falls to lower-case only (**code**). `asset_services` has `UNIQUE (asset_id, port, protocol)` but only a manual writer (plain INSERT) |
| network / CIDR | `ParseCIDR` → canonical (`normalize.go:400-408`) | **OK** | — |
| Asset merge (dedup review approve) | `ApproveAndMerge` + `mergeAssetReferences` (`asset_merge_plan.go:120`) + post-commit `RecomputeFingerprintsForAsset` (`admin_dedup_handler.go:83`) | **BROKEN** | **P9:** two assets with the same finding; the merged asset's copy is `accepted` / `accepted_risk` with a Jira link. After merge the recompute **deletes** that row and keeps the kept asset's `new` row: risk acceptance and ticket link gone. The delete cascades comments, activities (audit trail), approvals, validation evidence, pentest retests, suppressions, group assignments (§2.4) |
| Dedup review queue | `uq_asset_dedup_review_pending (tenant_id, keep_asset_id) WHERE pending` (`000170:6`) | **PARTIAL** | identifier reviews are select-then-insert (`asset_dedup_repository.go:140-232`); no detector exists for normalization-variant or cross-type duplicates |

### 2.4 What a finding delete takes with it

`RecomputeFingerprintsForAsset` resolves a post-merge collision with
`DELETE FROM findings` (`finding_repository.go:2696-2701`). Foreign keys to
`findings(id)` on the migrated schema:

`ON DELETE CASCADE`: `finding_activities`, `finding_comments`,
`finding_status_approvals`, `validation_evidence`, `pentest_retests`,
`finding_suppressions`, `finding_group_assignments`, `finding_remediation_keys`,
`finding_branch_occurrences`, `finding_data_flows`,
`finding_verification_checklists`, `compliance_finding_mappings`,
`compensating_control_findings`, `ai_triage_results`.
`ON DELETE SET NULL`: `findings.duplicate_of`, `ioc_matches.finding_id`,
`iocs.source_finding_id`.

A dedup step must therefore never delete a finding that carries state; it must
merge into the survivor and tombstone the loser (RFC-043 §5).

### 2.5 Other entities

| Entity | Current identity | Status | Evidence | Proven failure |
|---|---|---|---|---|
| Vulnerability aliases (GHSA/OSV) | none — `vulnerabilities.aliases` exists (`000011:10`), never filled (`processor_cves.go:164-202`); CTIS has no alias field | **MISSING** | `cve_id` regex is upper-case only (`pkg/domain/vulnerability/entity.go:11`); ingest reads only `CVEID`, never `CVEIDs` (`processor_cves.go:54-56`) | the same lodash vuln as `CVE-2021-23337` from one tool and `GHSA-35jh-r3h4-6jhm` from another → 2 findings (**code**); a lower-case CVE is never catalogued and misses the case-sensitive KEV join (`kev_escalation.go:54`) (P14 shows the lower-case finding) |
| Components | `components.purl` verbatim, `UNIQUE (purl)` (`000044:45`); `ON CONFLICT DO NOTHING` (`component_repository.go:59-80`) | **PARTIAL** | no PURL normalization: case, qualifiers, type `golang` vs `go` (`processor_components.go:449-458`, `value_objects.go:272-289`) | `pkg:pypi/Django@4.2` vs `pkg:pypi/django@4.2` → 2 components; remediation groups (keyed by component id) split the same way (**code**) |
| Asset components | `(asset_id, component_id, path)` (`000044:25`) and `(tenant_id, asset_id, name, version, branch)` (`000060:148-152`, no ecosystem) | **BROKEN** | the second index collides across ecosystems; ingest swallows "duplicate" errors (`processor_components.go:530-541`) | npm `debug@1.0.0` and pypi `debug@1.0.0` on one asset → the second link is silently dropped (**code**). A manual add drops the namespace: `@angular/core` → `pkg:npm/core` (`internal/app/asset/component.go:86-104`) |
| Exposure events | sha256 over {tenant, type, title, source, asset_id, whitelisted details} (`pkg/domain/exposure/entity.go:136-165`); `UNIQUE (tenant_id, fingerprint)` (`000028:47`); `ON CONFLICT` keeps state (`exposure_repository.go:321-334,432-445`) | **BROKEN** | `BulkUpsert` does not dedupe its batch (`exposure_repository.go:369`); asset id in the key but a merge repoints `asset_id` without recomputing (`asset_merge_plan.go:53`) | **P18:** a batch of 4 with one duplicate → `ON CONFLICT DO UPDATE command cannot affect row a second time`, **0 rows** written. After an asset merge the next check creates a second exposure and the moved one never auto-resolves (**code**, also #852) |
| `exposures` table | no key, no writer (`000013:7`) | n/a | — | dead table; its rows were copied to `exposure_events` (`copy_old_exposures`), dropped in a later release |
| Exposure bridge (secret finding → `credential_leaked`) | tenant, type, finding title, `secret_scan`, asset, `service`, `path` (`exposurebridge/bridge.go:163-213`); read-then-create, race handled (`apply.go:28-46`) | **PARTIAL** | no line, no secret identity | two different AWS keys flagged by one rule in one file → 1 exposure; a title or asset change → new exposure, old stays open (**code**) |
| Leaked credentials (import) | `CalculateFingerprint`: lower(identifier), type, source + breach/code/paste fields, no secret (`pkg/domain/credential/import.go:157-213`); read-then-create with re-read (`credential_import.go:156-177`) | **PARTIAL** | different recipe than the bridge | one key found by the secret scan and imported as a code-source credential → 2 `credential_leaked` exposures (**code**) |
| CT names (certmonitor) | exposure events titled `Subdomain seen in Certificate Transparency: <host>`, asset = `nearestAsset` (`certmonitor/service.go:467-554`) | **BROKEN** | asset id in the fingerprint changes when a closer asset appears; overlapping roots (`selection.go:91-93`) emit the same fingerprint twice in one batch | run 1 → exposure on the root asset; once `dev.example.com` exists, run 2 → a second exposure, first stays active. Overlapping verified/unverified roots make every sweep fail on the in-batch duplicate (same failure as P18) (**code**) |
| IOCs | trim + lower (`pkg/domain/ioc/indicator.go:215-223`); `UNIQUE (tenant_id, ioc_type, value_normalized)` (`000156:60`); `ON CONFLICT DO UPDATE` | **PARTIAL** | no IP/URL/domain canonical form | `evil.com.` vs `evil.com`, `2001:db8::1` vs `2001:0db8:0:0::1` → 2 IOCs (**code**). `ioc_matches` unique only `WHERE telemetry_event_id IS NOT NULL` (`000156:100`) |
| Threat actors | none (`000121:4-41`); plain INSERT | **MISSING** | — | "APT29" twice → 2 rows (**code**) |
| KEV / EPSS | `cve_id` PK; KEV batch dedupes, EPSS does not (`threatintel_repository.go:244-252,510-561`) | **PARTIAL** | — | a feed with a repeated CVE fails the whole EPSS sync (**code**) |
| Tickets (Jira / GitHub) | `findings.work_item_uris TEXT[]`, no constraint; read → create issue → write array (`jira/sync_service.go:472-532`, `ticketing/github_ticket.go:142-180`) | **BROKEN** | idempotent only sequentially (`jira/sync_dedup_test.go:92-118`, `ticketing/github_ticket_test.go:161`) | two `create_ticket` workflow actions on one finding both see an empty array → 2 issues, one link lost (**code**). GitHub match is case-sensitive: `openctem/api` vs `OpenCTEM/API` → a new issue on every run (**code**). And P1b shows the ingest race erasing the array, after which the next sync opens a second ticket |
| Campaign epics | `UNIQUE (tenant_id, campaign_id, provider)` (`000177:15`); read → create epic → INSERT | **PARTIAL** | no insert-first | two concurrent calls → 2 Jira epics, one orphaned (**code**, acknowledged in a comment) |
| Notifications | `notification_outbox` has no dedup key or throttle (`000020:22-47`, `outbox/service.go:78-131`); delivery idempotency only (`Idempotency-Key: outbox-<id>`) | **MISSING** | SLA breach is de-duplicated by state transition only (`sla_escalation.go:90-99`) | every duplicate "created" from P1/P7 becomes a notification; no storm collapse |
| Commands | no idempotency key, plain INSERT from 8 call sites (`command_repository.go:46`); no `Idempotency-Key` handling in HTTP | **MISSING** | — | a client retry creates a second command (**code**) |
| Scan schedule | lease per occurrence, `UNIQUE (scan_id, scheduled_for)` on the run (`scan_schedule_store.go`) | **OK** | — | — |
| Manual scan trigger | `FOR UPDATE` on the scan, up to 3 concurrent runs (`pipeline_run_repository.go:380-395`) | **PARTIAL** | — | a double click → 2 runs (**code**) |
| Ingest reports v1 sync | none (`ingest_handler.go:608-668`) | **PARTIAL** | findings dedupe by fingerprint | **P8:** rows idempotent; side effects and enrichment re-run |
| Ingest reports v1 async | `UNIQUE (tenant_id, report_id, payload_sha)` (`000175:29`) | **PARTIAL** | raw-byte SHA, not sensor-scoped, `report_id` may be `''` | the same report re-serialized is a new job (**code**) |
| Ingest reports v2 | `(tenant, sensor, report_id)` (`000237:63`), segment keys, `Content-Digest` replay check (`v2_receiver.go:326-329`) | **OK** | — | a re-compressed replay gets 409 instead of a no-op (**code**); v1 + v2 of one report are both processed |
| Branch occurrences | `UNIQUE (finding_id, branch_id)` (`000173:37`), `ON CONFLICT DO UPDATE` | **BROKEN** | the caller does not dedupe fingerprints in a batch (`processor_findings.go:607-634`) | **P18:** a report with one duplicated finding → **0** occurrences recorded for the whole report (only a warning) |
| Network VA without a CVE | F1(b) `generic`: rule + title — **port not in the key** | **BROKEN** | `ctis/fingerprint.go:201-209` | **P18:** Nessus plugin 51192 on ports 443 and 8443 → **1** finding |
| Nessus / DefectDojo converter fingerprints | `nessus:host:plugin:port/proto`, `defectdojo:<hash>` (`nessus/converter.go:242`, `defectdojo/converter.go:130`) | **BROKEN** | not hex → discarded by `isValidFingerprint` | DefectDojo's "stable across re-imports" key is never used; two jars with one CVE on a product merge via `netva::<cve>` (**code**) |
| SARIF via `/ingest/scanner?scanner_type=sarif` | `matchBasedId/v1`, else the usable value under the **lowest key**, long values hashed (`resultFingerprint`, the SARIF adapter) — the rule `ctis.FromSARIF` applies on `/ingest/sarif` | **OK** (RFC-043 item 12) | was the first map entry (random) | — |
| SARIF parsers inside the API | one parser, `ctis.FromSARIF` through the ctis importer; it maps `codeFlows` to `data_flow`. The in-tree adapter and `pkg/parsers/sarif` are deleted, and so is the API's unused code-flow converter | **OK** | — | every entry point stores the same title, data flow and identity |
| Nessus `.nessus` parsing | one parser, the ctis importer (`importer.FormatNessus`), behind `POST /findings/imports`; the API's own parser, findings converter and host-only asset import are deleted | **OK** (RFC-043 item 12) | was three XML models | every plugin result, host-level ones included, keys on the network identity (host, CVE or plugin, port) |
| In-tree adapters (`internal/infra/adapters/*`) vs sensor parsers | two implementations of trivy/semgrep/nuclei/betterleaks parsing with different fingerprints | **PARTIAL** — identity no longer depends on it | API nuclei adapter: `GenerateSAST(host, template, 0)` (`nuclei/adapter.go:164`); sensor: `template|host|matched-at|matcher` | with identity version 2 the sensor or adapter fingerprint is only a sighting key, so the same nuclei result through `/ingest/scanner` and through the sensor keys on the same server recipe; the parsers are still two copies in two repositories (follow-up: canonical converters in `ctis`, as `FromSARIF` and the recon converter already are) |
| Threat models | `UNIQUE (tenant_id, scope_type, scope_ref_id)` with `scope_ref_id` NULL for tenant-wide (`000189:33`); unlocked select-then-insert (`threat_model_repository.go:125-170`) | **BROKEN** | NULLS DISTINCT | **P18:** two tenant-wide models inserted for one tenant |
| Attack paths | not stored (the unused `attack_paths` tables were dropped by migration 001491); paths computed on read | n/a | — | — |
| Remediation groups | `finding_remediation_keys` PK `finding_id`, `ON CONFLICT DO UPDATE` | **PARTIAL** | key `sca:<component_id>` inherits the PURL split; stale key never deleted (`key_applier.go:32-34`) | (**code**) |
| Suppression rules | no uniqueness on criteria; `finding_suppressions UNIQUE (finding_id, rule)` | **OK** (rules are user data) | rules match on tool/rule/asset/path, not fingerprint (`suppression/entity.go:320-350`), so they survive re-keying | — |
| Asset dedup review pairs | partial unique on `keep_asset_id` | **BROKEN** | keep = most findings (`correlator.go:186-193`); reversed pending pairs not checked (`asset_dedup_repository.go:241-243`) | scan 1 proposes keep A/merge B, scan 2 keep B/merge A → two contradictory pending reviews (**code**) |
| Comments / activities | append-only, cascade with the finding | **OK** | — | lost on a finding delete (§2.4) |

### 2.6 Branch counters

`repository_branches.findings_total` and `findings_critical/high/medium/low` count
the open findings (`is_open_finding_status`) **present on a branch**: the finding
has an `open` row in `finding_branch_occurrences` for that branch, or it has no
occurrence at all and `findings.branch_id` is the branch (rows from before the
occurrence model). A finding present on `main` and on `feature/x` counts on both;
one fixed on `feature/x` (occurrence `auto_fixed`) counts only on `main`. Migration
`branch_counts_from_occurrences` (RFC-144 §4); before it the counters read only
`findings.branch_id`, the finding's one headline branch, and disagreed with the
findings list filtered on a branch.

Statement triggers keep them up to date:

- `trg_fbo_branch_counts_insert` / `_delete` on `finding_branch_occurrences`
  recount the distinct branches of the statement's rows;
  `trg_fbo_branch_counts_update` recounts the old and new branch of every
  occurrence whose state or branch changed (a re-sighting recounts nothing).
- `trg_findings_branch_counts_insert` / `_delete` on `findings` recount the
  statement's `branch_id`s; `trg_findings_branch_counts_update` recounts the old
  and new `branch_id` and every occurrence branch of a finding whose `branch_id`,
  `status` or `severity` changed.
- `refresh_branch_finding_counts(uuid[])` locks the touched branch rows in id
  order, then recounts each branch once in one aggregate pass. It reads
  occurrences within the branch's repository tenant only, and skips a branch
  whose repository is gone, as in the cascade of a tenant delete.

The branch compare (`GET /repositories/{id}/branches/compare`,
`BranchRepository.CompareBranches`) applies the same presence rule, so the
compare, the counters and the list filtered on a branch agree.

The counts are a recount, not deltas, so they stay exact and heal a counter that
drifted. The row trigger replaced in `branch_finding_counts_per_statement`
recounted the whole branch five times for every inserted row: 5,000 findings took
37.6 s in research/241, against 7.3 s with the trigger off. Recounting from
occurrences costs the same as from `branch_id` on a database with statistics
(5,000 findings on a branch: insert, occurrence upsert, re-sighting and bulk
close within 5 % of the previous triggers). Tests:
`internal/infra/postgres/branch_counts_occurrences_db_test.go`,
`tests/integration/branch_finding_counts_test.go`.

## 3. Open pull requests that change identity

Read from the PR diffs on 2026-10-03; line numbers are the PRs' new-file lines.

| PR | What it does to identity | Gap |
|---|---|---|
| #849 type_details / `secret_fingerprint` | HMAC-SHA256 (128 bits) of `TrimSpace(MaskedValue as reported)`, key `"openctem/secret-fingerprint/v1/" + tenant_id` (`secret_preview.go:78-90`); stored in `type_details` JSONB, **no index, not part of the finding fingerprint** (develop still feeds the raw `MaskedValue` to `GenerateAuto`, `processor_findings.go:735-752`); no backfill | The input is whatever the scanner calls the masked value, so two secrets masked alike share it and one secret reported raw vs masked gets two values. The key is derived from a public constant + tenant id, so for a scanner that reports the raw secret the 128-bit value (returned by the API) is an offline guess oracle. `enrichSecretFields` (`finding.go:2935-2937`) does not carry it across a merge. RFC-043 §4.2 asks for a keyed HMAC over the **normalized raw secret**, keyed with a per-tenant secret the server holds (so the value is not a guess oracle) |
| #835 CT names → assets | `normalizeDomain` (lower, trailing dot, strip `*.`); exact `GetByNames` (type-blind) then ingest `ON CONFLICT (tenant_id, name)`; evidence `UNIQUE (asset_id, rule, source)` with `ON CONFLICT` (`000324:45`, `attribution_repository.go:58-76`); merge plan gains `easm_evidence` + `mergeAttribution` (most recent human decision wins) | No IDNA (U-labels dropped, A-labels kept raw). A kept asset with an automatic `needs_review` record and a merged legacy (implicitly confirmed) asset stays `needs_review`, blocking scans that ran before |
| #852 DNS-only checks | Exposure events; fingerprint = sha256(tenant, event_type, title, source, **asset_id**, `domain`) (`pkg/domain/exposure/entity.go:136-165`, develop); `BulkUpsert ON CONFLICT (tenant_id, fingerprint)` keeps state; auto-resolve/reopen only rows it resolved itself; `unknown` neither raises nor clears | **Develop bug, inherited:** an asset merge repoints `exposure_events.asset_id` (`asset_merge_plan.go:53`) without recomputing the stored fingerprint → the next check on the kept asset creates a second exposure and the moved one is never auto-resolved. A rename changes title/domain and orphans the old exposure `active`. Archived assets drop out of `DueTargets`, their exposures never resolve |
| #867 / #881 RFC-039 retest | `finding_retests` bound by `finding_id` (CASCADE); one pending per finding (`ux_finding_retests_one_pending … WHERE status='pending'`); tick claimed by CAS; settle locks retest + finding; reopen still by fingerprint; #881 restarts SLA on each reopen (no idempotency key) | Cooldown and caps are read-then-insert (not atomic). No idempotency key on dispatch: if `SetCommands` fails the row is settled `unknown` while the commands still run. After a merge or fingerprint change, re-detection creates a new finding, so the old resolved one (with its retest history) never regresses — no reopen, no fresh SLA. Deleting a finding (B1) cascades the retest history |
| #878 RFC-042 | Three layers (source records → links `asset_sources.linked_by` → canonical); inline strong-key / exact-name match, windowed hostname/IP only **propose** merges; private IPs keyed by (zone, address); split = merge plan in reverse; identity keys per type for repository, host, certificate (sha256), iam_user, domain; service rows `UNIQUE (tenant_id, asset_id, port, transport)` | Defines no key for ip, url, container image or cloud resource; F7 (name unique regardless of type) is a known limit — the cross-type absorb of §2.3 |

## 3a. Against verified practice

Against the verified practices listed in RFC-043 §16 (R-numbers as there). Areas the research does not cover (asset
normalization, certificates, secrets, concurrency, lifecycle, tickets, testing)
are judged against the probes above only.

| Practice | Today | Gap |
|---|---|---|
| R1 Layered identity: tool's stable id, else explicit per-tool fields | Any ≥16-hex string the sensor sends is the identity; non-hex tool ids (Nessus, DefectDojo, gitleaks) are discarded; no per-tool field list | B23; identity is decided by whoever wrote the sensor |
| R2 Explicit scope; duplicates kept as linked records; earliest wins | Scope hashed into the fingerprint (asset id); merge collisions **delete** the moved row; `duplicate_of` never written | B1 |
| R3 SAST: tool + rule + path + partialFingerprints, no absolute lines | semgrep OSS fallback and `ctis` `sast` key on start/end line; `partialFingerprints` stored but not used | B3 |
| R4 Content hash + occurrence index; renames need explicit handling | `sast-content` exists in ctis but is unreachable from ingest; no rename handling | B3, D12 |
| R5 Triage follows the fingerprint across branches | finding identity is branch-independent (`finding_branch_occurrences`), so triage does carry across branches — **OK** | — |
| R6 Versioned fingerprints, compare on the newest shared version | no version stored (P15) | blocks any recipe change |
| R7 OSV `aliases` only, equivalence classes | `aliases` column never filled; GHSA ids not catalogued | B16 |
| R8 Correlation includes ecosystem/distro; per-source status | no correlation; one status per row, last writer for most columns | B6, B13 |
| R9 Canonical PURL, qualifier allowlist | PURL stored verbatim | B24 |

## 4. Edge-case checklist

"Covered" names an existing test in the repository that exercises the case on a
real database or the real function. Probes from this audit (`P*`) are listed as
evidence but are throwaway and **not** in the repository, so they do not count as
coverage.

### 4.1 Findings

| # | Edge case | Coverage |
|---|---|---|
| E1 | Two concurrent ingests of the same new finding produce one row | Not covered (P1 shows 1 row) |
| E2 | …and report exactly one "created" and fire hooks once | Not covered — **fails** (P1) |
| E3 | ON CONFLICT never overwrites tickets, metadata, assignee, SLA | Not covered — **fails** (P1b) |
| E4 | Same finding twice in one report | Not covered — counts wrong (P7) |
| E5 | Re-sent identical report is idempotent | Partially: `ingest_v2_test.go` (v2 report id); v1 not covered (P8: idempotent rows, broken counter) |
| E6 | `occurrence_count` grows by one per sighting | Not covered — **fails** (P8) |
| E7 | SAST line shift (code inserted above) keeps the finding | Not covered — **fails** (P4) |
| E8 | SAST finding moved to another file / renamed file | Not covered |
| E9 | SAST same rule twice in one function | Not covered |
| E10 | Windows vs POSIX path, `./src` vs `src`, absolute sensor path | Partially: betterleaks strips base path (sensor tests); API: not covered |
| E11 | Path case (upper-case versus lower-case file names) — `sast` lower-cases, `sast-content` keeps case | Not covered |
| E12 | SCA version bump, still vulnerable | Not covered — **fails** (P5) |
| E13 | SCA same package in two manifests | Not covered (P5: merges, keeps one path) |
| E14 | SCA PURL case / qualifiers / `v` prefix | Not covered |
| E15 | Container re-tag of one digest | Not covered |
| E16 | Secret moved to another line | Not covered — **fails** (P12) |
| E17 | Two secrets with the same mask on one line | Not covered — merges (P12) |
| E18 | Secret rotated (new value, same place) | Not covered |
| E19 | DAST same template on two URLs | Not covered — merges without a sensor fingerprint (P6) |
| E20 | DAST query-value churn (`?id=1` / `?id=2`) | Not covered (sensor fingerprint splits them, **code**) |
| E21 | Network VA same CVE, same port, two scanners | Covered: `internal/app/ingest/processor_findings_netva_fingerprint_test.go` (`…_SameCVESameHostDifferentScanner_Dedups`, `…_CVEIDvsCVEIDsAgree`); P15 |
| E22 | Network VA multi-CVE plugin vs single-CVE plugin | Not covered — **fails** (P2) |
| E23 | Network VA port vs host-level | Not covered — splits (P2, P15) |
| E24 | Same CVE via package (trivy) and via host (Tenable) | Not covered — 2 findings, no correlation (P2) |
| E25 | Cross-tool merged finding not closed while any tool still sees it | Not covered — **fails** (P11) |
| E26 | Reopen after fix keeps the same row and history | Covered: `internal/infra/postgres/finding_regression_db_test.go`; P10 (same row, `confirmed`) |
| E27 | Reopen respects deliberate dispositions (FP, accepted) | Covered: `internal/infra/postgres/finding_reopen_human_resolved_db_test.go` |
| E28 | Fingerprint algorithm change keeps triage state | Not covered — no version is stored |
| E29 | Sensor fingerprint scheme change (e.g. semgrep login on/off) | Not covered |
| E29a | SAST engine change, semgrep to opengrep (same rules) | Covered: the ctis `opengrep` format keeps the semgrep fingerprint (path, rule, line) as the finding's fingerprint and puts opengrep's match-based id in `matchBasedId/v1`, so the first opengrep sighting adopts the stored version-1 finding and re-keys it to version 2 with its ticket and owner. A decided finding stored without code stays where it is, and its result opens once as a linked finding ("What a decision was made on") (`tests/integration/sast_engine_change_test.go`). SARIF imports carry over too: the SAST key holds no tool name or engine fingerprint (rule, path and the flagged code), so the same rules on either engine give the same key |
| E30 | Tool version renames a rule id | Not covered |
| E31 | Pentest: two findings with one title in a campaign | Not covered — **fails** (**code**) |
| E32 | Manual fingerprint field-boundary collision | Not covered — **fails** (P13) |
| E33 | Manual finding vs identical scanner finding | Not covered (never dedups by design) |
| E34 | CVE id case on the finding | Not covered — **fails** (P14) |
| E35 | GHSA/OSV alias of a CVE | Not covered |
| E36 | Hostile sensor supplies a colliding fingerprint | Not covered (scoped by composite asset id, **code**) |

### 4.2 Assets and merge

| # | Edge case | Coverage |
|---|---|---|
| A1 | `Example.COM.` vs `example.com` | Covered: `pkg/domain/asset/normalize_test.go`; P3 |
| A2 | IDN U-label vs punycode | Not covered — **fails** (P3) |
| A3 | Wildcard `*.x` vs `x` — one rule for CT and ingest | Not covered — rules disagree |
| A4 | IPv6 forms, IPv4-mapped | Covered: `normalize_test.go`; P3 |
| A5 | IPv4 leading zeros | Not covered — **fails** (P3) |
| A6 | Bracketed IPv6 host | Not covered |
| A7 | URL default port, case, trailing slash | Covered: `normalize_test.go`; P3 |
| A8 | URL with vs without scheme | Not covered — splits |
| A9 | http_service stored name equals lookup key | Not covered — **fails** (P17) |
| A10 | Repo ssh vs https vs `.git` | Covered: `normalize_test.go`; P3 |
| A11 | Repo `.git/` trailing slash | Not covered — **fails** (P17) |
| A12 | Repo from SCM import vs CI ingest | Not covered — splits (**code**) |
| A13 | Container `nginx` vs `docker.io/library/nginx`, tag vs digest | Not covered — **fails** (P3) |
| A14 | Two ARNs that differ after `/` | Not covered — **wrong merge** (P17) |
| A15 | S3 bucket URL forms | Not covered — **fails** (P17) |
| A16 | Certificate fingerprint forms | Not covered |
| A17 | Same name, different asset type | Not covered — **absorbed** (P17) |
| A18 | Concurrent ingest of one new asset | Covered by ON CONFLICT; P1 |
| A19 | Merge moves every asset reference | Covered: `asset_merge_coverage_test.go` (`TestAssetMergeCoversEveryAssetReference`) |
| A20 | Merge recomputes finding fingerprints | Covered: `finding_fingerprint_recompute_test.go` |
| A21 | Merge keeps the triaged copy when both assets have the finding | Not covered — **fails** (P9) |
| A22 | Merge keeps comments, activities, evidence of the duplicate | Not covered — **fails** (cascade, §2.4) |
| A23 | Recompute runs in the merge transaction | Not covered — runs after commit, best-effort |
| A24 | Split (un-merge) | Not covered — no split exists |

### 4.3 Other entities

| # | Edge case | Coverage |
|---|---|---|
| O1 | Exposure batch containing a duplicate | Not covered — **fails** (P18) |
| O2 | Exposure fingerprint after asset merge / rename | Not covered — duplicates (**code**) |
| O3 | CT name whose nearest asset changes | Not covered — duplicates (**code**) |
| O4 | IOC canonical forms (trailing dot, IPv6, URL slash) | Not covered |
| O5 | Threat actor created twice | Not covered |
| O6 | Tenant-wide threat model regenerated concurrently | Not covered — **fails** (P18) |
| O7 | Two `create_ticket` actions for one finding at once | Not covered (sequential idempotency covered by `jira/sync_dedup_test.go`, `ticketing/github_ticket_test.go`) |
| O8 | GitHub owner/repo case differs from the issue URL | Not covered |
| O9 | Ticket link survives re-ingest | Not covered — **fails** on the race path (P1b) |
| O10 | Notification storm / duplicate "new finding" | Not covered |
| O11 | Command create retried by the client | Not covered |
| O12 | v1 report re-POST | Not covered (P8) |
| O13 | v2 report replay, same digest | Covered: `tests/integration/ingest_v2_test.go` |
| O14 | Branch occurrences with an in-batch duplicate | Not covered — **fails** (P18) |
| O15 | PURL case / qualifiers / `golang` vs `go` | Not covered |
| O16 | Same package name in two ecosystems on one asset | Not covered |
| O17 | GHSA ↔ CVE alias | Not covered |
| O18 | EPSS feed with a repeated CVE | Not covered |
| O19 | SARIF result with two `fingerprints` entries (adapter path) | Not covered |
| O20 | Same result via sensor parser and in-tree adapter | Not covered |
| O21 | Reversed asset dedup review pair | Not covered |
| O22 | Validation evidence re-POST | Not covered |

## 5. How the evidence was produced

Scratch PostgreSQL 17 (`postgres:17-alpine`) on a random local port, migrated
with `migrate/migrate:v4.18.3` to `000272`. The probes are Go tests in
`tests/integration` that build `ingest.NewService` with the real postgres
repositories (the same constructor as `ingest_host_exposure_test.go`) and log
`RESULT` lines:

| Probe | What it does | Result |
|---|---|---|
| P1 | 12 goroutines ingest one new network-VA finding at once | 1 finding row, 1 asset row, `sum(FindingsCreated)=2`, `occurrence_count=2` |
| P1b | Ticket link + metadata + `in_progress` on a finding, then the race loser's insert (`CreateBatchWithResult` with a fresh entity, same fingerprint) | `Created=1`, `work_item_uris={}`, `metadata={}`, status kept, returned id does not exist |
| P2 | One CVE on one host: Nessus :443, Qualys host-level, Qualys :443 listing two CVEs, trivy package, trivy lower-case CVE | 4 findings |
| P3 | 13 spelling pairs through asset ingest | 17 assets (13 expected) |
| P4 | SAST at line 42 marked FP, rescan at line 45 | FP row kept (stale), new row `new` |
| P5 | lodash 4.17.15 in progress with Jira link, rescan at 4.17.20, then two manifests | old row resolved with link, new row `new` without link; manifests merged |
| P6 | Same nuclei-style finding on two URLs, no sensor fingerprint | 1 finding |
| P7 | Same finding twice in one report | 1 row, `FindingsCreated=2` |
| P8 | Same report sent twice | 1 row, `occurrence_count=1` |
| P9 | Asset merge where the merged copy is `accepted_risk` + Jira | recompute deletes it; survivor is `new`, no link |
| P10 | Fix scan then re-detect | same row, `resolved` → `confirmed` |
| P11 | trivy creates, grype re-sees, trivy misses | `resolved` |
| P12 | Secret same mask twice on one line, then moved | 1 row for the two; move → new row, old resolved |
| P13 | Manual fingerprint boundary | identical hashes |
| P14 | CVE case, GHSA, PURL case | finding `cve_id` lower-case, no GHSA catalog row |
| P15 | Same CVE+port Nessus/Qualys, then host-level; `partial_fingerprints` | 1 then 2; only `composite/base` stored |
| P16 | 8 reports first-see one CVE concurrently | 1 catalog row |
| P17 | http_service, cross-type, ARN, repo `.git/`, s3 | see §2.3 |
| P18 | exposure batch with a duplicate; two tenant-wide threat models; Nessus no-CVE plugin on two ports; report with a duplicated finding on a default branch | 0 exposures (batch error); 2 models; 1 finding; 0 branch occurrences |

### DAST identity repair (2026-10-14)

A producer that moved the HTTP method from a `method`/`request` property into
the CTIS web location made every re-sighted DAST finding a new one (method
"" instead of GET), leaving its triage behind. Ingest now reads the method
from every place a producer puts it and treats a missing one as GET. Findings
already forked are folded once by `refingerprint -dast-repair` (dry run by
default; `-fold-dast-rules wp-user-enum` also folds the listed fixed-path
templates per origin; `-apply` commits). The earliest-created finding
survives with its triage, comments and tickets; each other becomes a
tombstone (`status = duplicate`, `duplicate_of`) through the finding merge,
with an activity on both and a `finding.duplicate_marked` audit row naming
both ids (`metadata.reason = dast_identity_repair`). A second run changes
nothing.

### A changed taint source flags a decision for review

A trace is never part of a finding's identity, but the source of a taint
finding is what a false-positive or accepted decision usually argues about.
When a re-scan reports a decided finding whose trace starts at another source
(`vulnerability.TaintSourceHash`: the source step's file and code; lines and
intermediate steps ignored), the decision **stands** and a review flag is
raised before the trace is replaced: a row in `finding_decision_reviews`
(reason `taint_source_changed`, the old and new source hashes), a
`decision_review` timeline entry and an audit row, in one transaction. A
person with the approve permission revisits the decision; the flag clears when
the finding's status changes. A changed source is a reason to look again,
never proof the decision was wrong, so the platform does not reopen it (it
did before migration `002154`; rows in `finding_decision_suspensions` are that
history). A report without a trace, or one whose intermediate steps changed,
raises nothing.

## Merging assets keeps everything

All three asset merges (a person approving a duplicate review, the canonical
name runner, repository identity) go through `mergeAssetReferences`, which now
folds the merged asset's own row into the kept row before its children move
(`internal/infra/postgres/asset_merge_fold.go`). Nothing the merged asset knew
is dropped:

| Part | Result on the kept asset |
|---|---|
| Tags, compliance scope | Union (compliance scope is capped at 20 by a check; the overflow stays in the alias record) |
| Properties | Deep merge: objects recurse, lists are united, the kept value wins a clash and the other value is recorded as a conflict under its dotted path |
| Description, classification, environment, sub type, notes, regulatory owner | The kept value stands; an empty one takes the merged value; a different merged value is recorded as a conflict |
| Criticality, owner, exposure, data classification | The per-source records move with the asset and the organization's reconciliation policy decides again, so a person's edit wins; with no source record the stronger value stands (highest criticality, most exposed, highest classification) |
| Crown jewel, internet-accessible, personal / health data flags | Either side true gives true |
| First seen, discovered | Earliest; last seen: latest |
| Relationships, findings, owners, ports, about 90 child tables | Moved (`asset_merge_plan.go`) |
| State history | Copied onto the kept asset (the table refuses updates) with `merged_from_asset_id` in its metadata |

The merged asset's id becomes an alias: `asset_aliases` holds `alias_id`,
the surviving `asset_id`, the whole merged row, its per-source records and
owners (`snapshot`), and the clashes above (`conflicts`). `AssetRepository.GetByID`
opens the surviving asset for an alias id, in the same tenant only. Merging an
asset that has aliases re-points them at the new survivor, so chains resolve in
one step. The existing `asset_merge_log` and audit entries are unchanged.

Not built yet: an "Undo merge" within 30 days. The alias record holds the
snapshot it needs, but re-splitting the moved children needs a per-row move map
that is not recorded yet.
