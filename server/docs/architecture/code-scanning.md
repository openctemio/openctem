# Code scanning: baseline, protected branches, full rescans

Design: [RFC-091](../rfcs/RFC-091-code-scanning-baseline.md). CI runs and the
gate: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md),
[RFC-077](../rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md). Branch
exposure: [branch-only-findings.md](branch-only-findings.md).

## Model

- **Settings** (`code_scan_settings`): a tenant template and per-repository overrides. They hold:
  - the protected branches (names, `*` patterns, `{default}`);
  - the capabilities (`sast`, `secrets`, `sca`, `iac`);
  - the rescan schedule;
  - routing;
  - enabled.

  A repository uses its own row, else the template, else the built-in defaults: `{default}` and `develop`, all capabilities, weekly, `auto`.
- **Baseline** (`repository_branches.baseline_*`): per branch, the state (`none`, `queued`, `running`, `done` or `failed`), the commit and time of the last completed full scan, the error, and the trigger of the last full scan.
- **Findings** stay where they always were. A full scan writes per-branch occurrences (`finding_branch_occurrences`) and reconciles them: a finding not seen by the tool on the branch is marked `auto_fixed`. Findings seen only on non-protected branches are branch-only and do not count as exposure.

**What runs today.** The settings and the baseline columns exist; nothing runs a full scan yet, neither on request nor on the schedule. Branches are scanned by their pipelines ([CI runs](../rfcs/RFC-051-ci-runner-identity-and-gate.md)). `POST /repositories/{id}/baseline` answers 409 with the code `CODE_SCAN_START_NOT_AVAILABLE` and writes nothing. A branch an earlier version marked `queued` reads as before that request: `done` when a full scan was completed, else `none`.

The marking behind it (`codescan.Service.Rebaseline`) never makes up a default branch. When `{default}` is protected and nobody named the default branch, it refuses with what to do.

## Code map

| Piece | Where |
|---|---|
| Domain (settings, validation, branch matching, states) | `pkg/domain/codescan` |
| Service (template, repository settings, status, re-baseline, audit) | `internal/app/codescan` |
| Repository (tenant-scoped; branches through the repository asset) | `internal/infra/postgres/code_scan_repository.go` |
| API (`/api/v1/ci/code-scanning/*`, CI/CD module, `scans:ci:read`/`scans:ci:write`, data scope on repositories) | `internal/infra/http/handler/ci_code_scan_handler.go`, `routes/ci.go` |
| Repository source contract | ctis `source` |
| Fetch mechanism (one commit, read-only, hardened) | sdk-go `pkg/source` |

## Authorization and isolation

- Reading needs `scans:ci:read`; changing settings, resetting them and asking for a full scan need `scans:ci:write`. Each change is audited: `code_scan_settings.updated`. A refused request for a full scan writes no entry; `code_scan.rebaseline_requested` stands in the log of earlier versions.
- Per-repository routes answer 404 for a repository outside the caller's data scope, and the list is filtered in SQL.
- `repository_branches` has no tenant column. Every query joins the repository asset and filters on its tenant, and per-repository settings reference the asset through a `(tenant_id, asset_id)` foreign key.

## Data flows (taint traces)

A SAST finding can carry the path tainted data takes from a source to the sink (`ctis` `data_flow`). Every producer reaches the same storage:

- **Producers.** The ctis importer maps semgrep and opengrep `dataflow_trace` and SARIF `codeFlows` (the first thread flow with a location) to `data_flow`. The sensor's semgrep scanner sends `data_flow` itself. `ctis.NormalizeDataFlow` bounds every trace (100 steps), makes paths repository-relative (absolute paths of the scanning machine are dropped), and masks credentials in step snippets.
- **Storage.** `finding_data_flows` holds one row per flow and `finding_flow_locations` one row per step (`source`, `intermediate`, `sanitizer`, `sink`, in step order). Ingest applies `ctis.NormalizeDataFlow` again on receipt, so a report from any producer (an older sensor or CI pin included) gets the same paths and masking. It then matches each trace to the finding by fingerprint within the ingesting tenant, for new and re-sighted findings alike (`FindingProcessor.persistDataFlows`, `DataFlowRepository.ReplaceDataFlows`). The trace is normalized first (`vulnerability.NormalizeDataFlows`: at most 50 flows of 100 steps, column limits, closed sets), then hashed (`trace_hash`, SHA-256 over the stored values). The commit the trace was reported for (`commit_sha`, from the finding's location or the report's branch, hex only) is stored with it but stays out of the hash. An unchanged trace that is reported for another commit gets that commit and nothing else (`moveTraces`), so it says where the trace was last seen; the lines are the same there; the web console links each step to its file at that commit.
- **Code around each location.** The platform never has the source. A producer that has it (the CI job, the sensor) reads, with `ctis/v2/codesnippet`, the flagged lines and five lines on each side for the finding, its related locations and every data flow step, inside the scanned tree only, bounded (20 flagged lines and 4 KB, 40 lines and 6 KB of context, binary and minified lines skipped), credentials masked and secret findings never read. Semgrep without a login writes `requires login` instead of the matched lines, so this is where such a finding gets its code. The finding stores `snippet`, `context_snippet` and `context_start_line`; a step stores its token (`snippet`), its column span and `context_snippet` / `context_start_line` (`finding_flow_locations`). The receiver masks credentials in every quoted code line again (`redactCodeSecrets` with `codesecret.Received`: also values without quotes in `.env`, shell, Dockerfile, YAML, properties, INI, JSON and XML; the file's path tells a value from an expression of source code), keeping the SAST key: when masking changes a snippet the hash of the code as received is kept as `snippetHash/v1`, and the producer's `snippetHash/v1` wins over the hash of a masked snippet (`vulnerability.SASTSnippetHash`). Every answer that carries code, the AI triage and the AI bundle mask it when it is read as well, with `codesecret.Mask`; see [values hidden when shown](#values-hidden-when-shown); `TestFindingCode_LeavesOnlyMasked` (getters) and `TestFindingCode_ColumnReadersAreKnown` (SQL) hold new readers to that. A value that starts with `{` or `[` stays readable, because it is usually a reference, a map or a list. A value of up to three digits stays readable, because it is usually a count or a switch. A finding seen again takes the lines around from the new report when none are stored, or when its main scanner now reports other lines; a report without them removes nothing, and when it reports other lines the old ones around are neither shown nor sent to an AI model (`Finding.ContextFits`); a secret's finding keeps what it has.
- **Re-scans.** The same trace leaves the rows alone. A changed trace replaces the finding's flows in one transaction, serialized per finding with an advisory lock; the tenant and the stored hash are re-checked under the lock. A report without a trace keeps the stored one: no trace is not evidence that the path is gone.
- **Identity.** The trace never feeds the fingerprint. A finding reported with, without or with a different trace stays the same finding.
- **Reads.** `GET /api/v1/findings/{id}` returns `data_flow` and `GET /api/v1/findings/{id}/dataflows` the traces, both behind the finding's own gate: tenant, data scope and pentest campaign membership; out of scope answers 404. The flow tables have no tenant column, so every query joins `findings` and filters on its tenant.

## Values hidden when shown

A scanner has to receive code as it is written; a reader does not need the
values in it. Two functions read one table of forms (`pkg/codesecret/forms.go`):

- `codesecret.Received` hides the well-known forms in code that is about to be
  stored. Keys made from code (`snippetHash/v1`) depend on its result, so a form
  is not added to it.
- `codesecret.Mask` hides at least the same and more, each time code is shown:
  arguments of a call that takes a credential, comparisons with one, defaults of
  a lookup, connection strings inside a string, SQL statements, commands and
  headers. A new form goes here, with an example in `forms_test.go`.

A value counts only next to a name or a call known for credentials:
`role == "admin"` and `setName("x")` stay. The name, the call, the quotes and the
line breaks stay, an empty value and a reference such as `${DB_PASSWORD}` stay
readable, and every mask has the same length.

What a scanner says about a finding (title, message, description, advice, its
own fields) goes through `safetext.RedactSecrets` in every answer, ticket, notice
and prompt. It hides the values that a sentence quotes from code and leaves the
sentence. `safetext.RedactReceived` is its counterpart for a text that is stored
in the place of the original. What a person of the organization writes as guidance
for a finding is shown as it was written.

What a web check for credentials extracted from an answer is hidden in the
evidence as a whole, there and wherever else the evidence has it
(`evidence.Record.Shown`); an address, a path and a version stay.

A finding about a stored credential (CWE-256, 259, 321, 522 or 798) shows its
line when each value in it is hidden as a whole. In doubt the line is replaced by
`[line hidden]`.
