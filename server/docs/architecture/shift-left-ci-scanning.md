# Shift-Left CI/CD Code Scanning

> Code scanning in customers' CI pipelines: the `openctem-ci` runner
> (repository openctemio/ci) scans the checked-out code, uploads to a CI run
> with the job's OIDC identity and asks the central gate. Identity, runs,
> pipelines and the gate: [ci-runner-identity.md](ci-runner-identity.md)
> ([RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md)). Platform-enforced
> checks, pull request comments and diff-aware runs (proposed):
> [RFC-077](../rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md). The former
> sensor CI mode ([RFC-008](../rfcs/RFC-008-native-shift-left-ci-scanning.md))
> was removed in sensor v0.11.0.

## 1. Component structure

```mermaid
graph TD
  subgraph CI["Customer pipeline (GitHub Actions, GitLab CI, Azure Pipelines, Bitbucket, CircleCI, Jenkins)"]
    SRC["checked-out repository"]
    R["openctem-ci scan --capability sast|sca|secrets|iac|container<br/>per-tool image, signed"]
    G["openctem-ci gate<br/>(aggregate: one verdict for every capability job)"]
    OUT["SARIF, GitLab security report, status file"]
    SRC --> R --> OUT
  end
  subgraph API["OpenCTEM platform (multi-tenant)"]
    EX["POST /ci/oidc/exchange → run token"]
    UP["POST /ci/runs/{id}/results<br/>CTIS, SARIF or a tool export<br/>202, applied by the ingest worker"]
    IN["ingest, binding ci_run<br/>repository asset only, never resolves"]
    FD["findings + finding_branch_occurrences"]
    EV["POST /ci/runs/{id}/evaluate<br/>central gate policy"]
  end
  R -- OIDC token --> EX
  R --> UP --> IN --> FD
  G --> EV
  EV -- "verdict: reasons, links" --> G
```

## 2. End-to-end data flow (one pull request)

Verified against openctemio/ci v0.4.0 (`cmd/openctem-ci`, `internal/platform`)
and the platform at v0.19.1 (unchanged on develop since). The steps on the
platform are detailed in [ci-runner-identity.md](ci-runner-identity.md#flow).

```mermaid
sequenceDiagram
  autonumber
  participant CI as CI job
  participant RUN as openctem-ci
  participant API as OpenCTEM API
  participant WK as Ingest worker
  CI->>RUN: scan --capability (one per job)
  RUN->>RUN: read CI env (repository, branch, commit, PR, fork)
  RUN->>RUN: run the tool (fixed argv, filtered env), convert to CTIS, mask secrets
  RUN->>API: POST /api/v1/ci/oidc/exchange with the job's OIDC token
  API-->>RUN: 201 run token (15 min, one run, one repository) and the secret hashing key
  RUN->>API: POST /api/v1/ci/runs/<id>/results (gzip, parts up to 24 MB)
  API-->>RUN: 202 upload id
  WK->>WK: ScopeReport, ingest with binding ci_run, branch occurrences, branch-only findings
  RUN->>API: GET /api/v1/ci/runs/<id>/results/<upload>?wait=10
  API-->>RUN: applied, counts, known (results already decided)
  RUN->>API: POST /api/v1/ci/runs/<id>/evaluate (scan failures, capabilities, .openctem.yml)
  API->>API: wait for the uploads, new vs baseline, decisions, KEV/EPSS/severity, break-glass
  API-->>RUN: pass or fail with reasons and links (503 INGEST_PENDING while uploads apply)
  RUN-->>CI: exit 0 pass, 1 fail, 2 not trustworthy
```

The branch, commit and pull request on the stored findings come from the
verified token, never from the report (`cirunapp.ScopeReport`).

## 3. Finding storage: repo vs branch

A finding has **branch-independent identity** (`findings`, unique
`tenant_id + fingerprint`); per-branch presence lives in
`finding_branch_occurrences`. One finding on `main` **and** a feature branch =
**one** `findings` row + **two** occurrence rows — cross-branch correlation
preserved, per-branch lifecycle enabled.

```mermaid
graph LR
  RB["repository_branches<br/>(per repo: main, feature/x, PR head)"]
  F["findings (canonical)<br/>tenant_id + fingerprint (UNIQUE)<br/>status = headline decision"]
  O["finding_branch_occurrences<br/>(finding_id, branch_id) UNIQUE<br/>status: open / auto_fixed / resolved<br/>first/last_seen (+scan,+commit)<br/>repository_id (denormalized)"]
  F -->|1..N occurrences| O
  RB -->|branch| O
```

**Invariants**
- Canonical `findings.status` changes **only** from a **default-branch, full-coverage** scan bound to a command that completed cleanly (feature/PR scans write occurrences only). Protects against a feature branch, a failed run or an unbound upload mass-resolving real findings.
- Default-branch flag is never silently re-pointed on ingest (anti-abuse).
- Auto-resolve is scoped (tool × scan × assets/branch) — a partial/PR scan never resolves findings outside its scope.
- A CI upload's `coverage_type: full` is the job's claim; the server keeps it only for a push run on the default branch, or on a branch the repository marks protected (`cirun.ScopeReport`, `Service.protectedPushRun`). Any other branch, a pull or merge request run and a fork are `partial`: a job on such a branch could claim anything. The runner sends `full` for a whole-repository scan of any pushed branch and leaves the decision to the server. A judged CI run that qualifies (OIDC-verified, a push of the default or a protected branch, every report full and clean, same tool and pipeline as the finding's last sighting, behind the blinding guard) closes what it proved fixed; see `branch-only-findings.md`, "CI runs that close findings".

### Which findings auto-resolve (decision, 2026-10)

Auto-resolve closes a finding because a scan **did not report it**. That is
only evidence of a fix when the scan provably covered the same code, so the
scope is deliberately narrow:

| Finding sits on | Auto-resolves? | Why |
|---|---|---|
| A repository asset, on its **default branch** (`findings.branch_id` → `repository_branches.is_default`) | Yes — only by a protocol v2 run **bound to a command** that completed with exit 0 and nothing rejected, an explicitly full scan of that branch, same tool and same scan profile as the finding's last sighting (see `sensors.md`), or by a judged, OIDC-verified CI run of that branch with the same proof (every report full and clean, the same tool and pipeline as the finding's last sighting, the blinding guard; `branch-only-findings.md`). An unbound report, a tenant upload or a v1 report never closes. | A clean full scan of the default branch with the same ruleset sees the whole codebase; absence means the code is gone. A failed run, a narrower ruleset or an unbound report proves nothing. |
| A repository asset, on a feature branch | No (its occurrence on that branch is marked `auto_fixed` instead) | A feature branch is not the source of truth. |
| A repository asset whose default branch fixed it while a **protected** branch still has it open | Not until that branch is fixed too: the close skips it; a whole-repository scan of the protected branch marks its occurrence `auto_fixed`, and a clean command-bound run then resolves the finding when no counting branch has it open (`branch-only-findings.md`) | A protected release line still ships the code. |
| A domain, host, IP, service, cloud or any other non-repository asset | **No** | Absence from a network or external scan is not evidence of a fix: hosts go down, ports get filtered, rate limits and template sets vary between runs. These findings close through retest/validation, a human, or the scanner reporting them fixed. `resolveBranches` only tracks branches for repository assets, and the auto-resolve query joins to the default branch, so this holds for every ingest path. |

`findings.branch_id` is what puts a finding in the first row. It is set when a
finding is created from a report that carries branch info, and — since this
decision — **backfilled** when an existing finding is reported again
(`FindingRepository.BackfillFindingBranches`, ingest Step 6):

- a finding with **no branch** (first ingested without branch info, or before
  branch tracking worked; that migration is now part of `001146_baseline`)
  takes the scanned branch;
- a finding on another branch **moves to the default branch** when the scan is
  of the repository's default branch, as recorded in `repository_branches`
  (never as claimed by the report — same anti-abuse rule as above);
- a feature-branch scan never moves a finding that already has a branch, and a
  branch is only ever attached to findings of its own repository.

Without the backfill a finding first seen without a branch, or first seen on a
PR branch (the common path for a newly introduced issue), could never be
auto-resolved however many default-branch scans later stopped reporting it.

Known gap: the Tenable `.nessus` findings import was designed to auto-resolve
host findings per batch (RFC-007) and emits a synthetic default branch for it,
but host findings have no branch, so it does not auto-resolve today. Enabling
absence-based resolution for that one server-side, batch-scoped path is a
product decision tracked separately; see `scan-coverage.md`.

## 4. Component responsibilities

| Component | Responsibility |
|---|---|
| openctemio/ci `cmd/openctem-ci` | Run one capability, convert to CTIS (ctis importers), mask secrets, write SARIF / GitLab report / status, upload, ask the gate |
| openctemio/ci `action.yml`, reusable workflow, `gitlab/templates` | CI packaging: image signature check, caches, SARIF upload to the code host (opt-in) |
| api `internal/app/cirun` | Exchange, runs, pipelines, gate, coverage, alerts |
| api ingest (`IngestForCIRun`) | Dedup, branch-aware occurrence write; a CI run never resolves |
| api prioritization | EPSS/KEV enrichment used by the gate |

## 5. Status

| Item | Status |
|---|---|
| OIDC identity, runs, gate, aggregate runs, six CI providers | Implemented (RFC-051) |
| Branch-aware findings, branch-only findings | Implemented |
| SARIF and tool-export upload into a run | Implemented |
| Pull request feedback: GitLab security report (merge request widget), SARIF to the code host (opt-in), job summary | Implemented in openctemio/ci |
| Platform check, pull request comments, diff-aware runs, policy modes | Proposed (RFC-077) |

The sensor protocol still serves `POST /api/v2/sensor/fingerprints/baseline-diff`
and the CI run API `POST /api/v1/ci/runs/{id}/baseline-diff`; no released runner
calls either today (RFC-077 decides their client).

## 6. Code map
```
openctemio/ci cmd/openctem-ci/{scan,gate}.go       runner commands
openctemio/ci internal/platform/run.go              OIDC exchange, upload, evaluate client
openctemio/ci internal/{scanner,redact,sarif,gitlab} tools, secret masking, outputs
api internal/app/cirun/                             exchange, upload accept and worker job, gate, pipelines, coverage
api internal/app/ingest/ci_run.go                   ci_run binding
api internal/app/ingest/processor_findings.go       occurrence write (Step 6)
api internal/app/ingest/service.go                  default-branch + full-coverage auto-resolve gate
migrations/001146_baseline.up.sql                  per-branch occurrence model (finding_branch_occurrences; squashed)
```
