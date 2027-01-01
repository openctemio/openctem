# CI runner identity and the CI gate

> Design: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md). How to
> connect a pipeline: [how-to/connect-ci-pipelines.md](../how-to/connect-ci-pipelines.md).
> The scanning path in CI itself: [shift-left-ci-scanning.md](shift-left-ci-scanning.md).
> Platform-enforced checks and pull request feedback (proposed): [RFC-077](../rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md).

## Components

```mermaid
graph TD
  subgraph CI["CI job (GitHub Actions, GitLab CI, Azure Pipelines, Bitbucket, CircleCI, Jenkins)"]
    R["openctem-ci<br/>(openctemio/ci)"]
    P["CI provider OIDC token"]
    P --> R
  end
  subgraph API["api"]
    H1["handler.CIRunnerHandler<br/>Exchange, AuthenticateRun, UploadResults, UploadStatus, Evaluate"]
    H2["handler.CIAdminHandler<br/>trust configs, runs, policies, overrides"]
    S["app/cirun.Service"]
    V["pkg/oidc.VerifyWorkloadToken<br/>(SSRF-guarded discovery + JWKS)"]
    Q["app/ingestqueue<br/>ingest_jobs kind ci_results,<br/>sealed ingest_payloads"]
    I["app/ingest.IngestForCIRun<br/>binding ci_run"]
    G["pkg/domain/cirun.Evaluate"]
    DB[("ci_trust_configs, ci_runs, ci_run_tokens, ci_run_findings<br/>ci_oidc_replay, ci_gate_policies, ci_gate_overrides")]
  end
  R -- "POST /ci/oidc/exchange" --> H1
  R -- "Bearer octci_: results, evaluate" --> H1
  H1 --> S
  H2 --> S
  S --> V
  S --> Q
  Q -- "ingest worker:<br/>ProcessUploadJob" --> I
  S --> G
  S --> DB
```

| Piece | Where |
|---|---|
| Domain: trust rules, claims parsing, run, gate evaluation | `pkg/domain/cirun` |
| Per-provider issuers, audiences and claim mapping (RFC-051 section 3.1) | `pkg/domain/cirun/providers.go` |
| Trust preview (sample token against a draft) | `internal/app/cirun/preview.go` |
| Workload token verification | `pkg/oidc/workload.go` |
| Service: exchange, continuation, upload scoping, policy resolution, evaluate, administration | `internal/app/cirun` |
| Ingest entry point and the `ci_run` binding | `internal/app/ingest/ci_run.go`, `binding.go` |
| Repository | `internal/infra/postgres/ci_run_repository.go` |
| Routes and their chains | `internal/infra/http/routes/ci.go` |
| Console | `web/src/features/ci-runners`: CI/CD integration page `/ci-cd` (pipelines, runs, coverage; Connections, Gate and Pull request feedback tabs, `?tab=connections`, `gate`, `feedback`; an old `?tab=setup` link opens the matching tab; the server builds its links in `pkg/weblink/pages.go`; "Connect a pipeline" in the page header and "Recent refused pipelines" from `GET /api/v1/ci/trust-refusals`, also announced above the pipelines for CI writers when any came in the last 7 days); `/ci-runners` and `/runners` redirect to `/ci-cd` |
| Pipelines: identity, status | `pkg/domain/cirun/pipeline.go`, `internal/app/cirun/pipelines.go`, `internal/infra/postgres/ci_pipeline_repository.go`, `handler/ci_pipeline_handler.go` |
| Coverage, expectations, retirement | `pkg/domain/cirun/coverage.go`, `internal/app/cirun/coverage.go`, `internal/infra/postgres/ci_coverage_repository.go`, `handler/ci_coverage_handler.go` |
| Alerts and stale sources (every 15 minutes, one replica) | `internal/app/cirun/alerts.go`, `internal/infra/controller/ci_alerts.go` |
| Migrations | the tables up to `001145` are in `001146_baseline` (migrations were squashed); later: `001220_ci_aggregate_runs`, `001261_ci_oidc_providers`, `001990_ci_runs_base_ref`, `002034_ci_trust_owner_pins`, `002040_ci_gate_policy_modes`, `002046_ci_runs_decoration`, `002049_ci_gate_policy_allow_repo_policy`, `002112_ci_gate_fixable_only`, `002125_ci_policy_permission`, `002127_ci_tenant_bound_audience`, `002137_ci_token_reexchange`, `002140_ci_run_findings_over_cap`, `002157_ci_gate_baselines`, `002184_ci_run_evidence_union`, `002196_ci_gate_policy_layers`, `002839_ci_pipelines_repository_archived` |
| Retention (hourly, one replica) | `internal/app/cirun/retention.go`, `internal/infra/postgres/ci_retention_repository.go`, `internal/infra/controller/ci_retention.go` |
| Break-glass notices to administrators (in-app and `ci.break_glass`) | `internal/app/cirun/admin_alerts.go` |

## Flow

The three calls a CI job makes, as of v0.19.1 (unchanged on develop since).
Every query below is tenant-scoped: the exchange takes the tenant from the
request body and trusts it only after a configuration of that tenant
admitted the token, and the run routes take it from the run the token
resolves to (`AuthenticateRun` sets `middleware.TenantIDKey` from
`run.TenantID`).

### Token exchange (`POST /api/v1/ci/oidc/exchange`)

```mermaid
sequenceDiagram
  autonumber
  box CI provider
    participant J as openctem-ci (internal/platform.Run)
    participant I as OIDC issuer
  end
  box api
    participant H as handler.CIRunnerHandler.Exchange
    participant S as cirunapp.Service.Exchange
    participant V as pkg/oidc.VerifyWorkloadToken
    participant DB as Postgres
  end
  J->>H: tenant_id, id_token, run_id or aggregate, hints (32 KB, unknown fields 400)
  Note over H: CIExchangeRateLimiter 600/min per address, 60/min per tenant+iss at that address
  H->>S: ExchangeInput
  S->>DB: EnabledTrustConfigs(tenant, unverified iss)
  alt none
    S-->>H: ErrExchangeRefused (nothing audited)
  end
  S->>V: per distinct provider and audience (and per configuration with pasted keys)
  alt key_source fetch
    V->>I: discovery + JWKS (SSRF-guarded, same host, TTL 1 h, stale up to 6 h, refetch at most every 30 s)
  else key_source pasted
    Note over V: signing_keys only, by kid; nothing is fetched
  end
  V-->>S: claims (sig, iss, aud, exp, nbf, iat, leeway 1 min, lifetime 24 h max, sub, jti), kid
  alt keys unavailable (fetch)
    S-->>H: ErrIssuerUnavailable, 503 Retry-After 30
  end
  alt kid not among the pasted keys
    S->>DB: audit ci_run.token_refused (unknown_key) + admin alert, once an hour per configuration
    S-->>H: RefusedError unknown_key, 401 CI_TOKEN_UNKNOWN_KEY
  end
  S->>S: admit - Rules.Admit (owners, repos, refs, envs, events, forks, protected ref, workflow_refs)
  alt not admitted
    S->>DB: audit ci_run.token_refused
    S->>S: noteRenamedRepository (admin alert, once a day per name)
    S-->>H: ErrExchangeRefused, 401 CI_TOKEN_NOT_TRUSTED
  end
  S->>DB: organizationOpen, RepositoryBoundElsewhere, PinOwner
  S->>S: PipelineKeyFromClaims, checkLegacyAudience, runnerRefusal (CI_RUNNER_MIN_VERSION)
  S->>DB: ClaimReplay (issuer, jti) - the same token again at most 5 times, same run only
  S->>DB: resolveRepositoryAsset (repo id, then host/path), UpsertPipeline (advisory lock per tenant, caps)
  S->>DB: CountPipelineRunsSince 1 h (300 max), CreateRun or OpenAggregateRun + AddRunToken
  S->>DB: TouchTrustConfig (last_used_at, last_key_id), audit ci_run.token_issued, CITrustSeen
  H-->>J: 201 run_id, octci_ token (TTL 15 min, SHA-256 stored), secret_key
```

Refusals before `admit` returned a configuration are one uniform 401 and are
not detailed to the caller; refusals after admission are
`CI_TOKEN_<CODE>` (`RefusedError`, `publicRefusal` in `reexchange.go`).
The handler maps `ErrRunnerOutdated` to `403 RUNNER_OUTDATED` and a
suspended organization to the shared suspension answer.

### Upload (`POST /api/v1/ci/runs/{id}/results`)

```mermaid
sequenceDiagram
  autonumber
  participant J as openctem-ci
  participant H as CIRunnerHandler (AuthenticateRun, UploadResults)
  participant S as cirunapp.Service
  participant Q as ingestqueue.Queue
  participant W as ingest worker
  participant G as ingest.IngestForCIRun
  J->>H: Bearer octci_, body (gzip from 4 KB, parts of at most 24 MB or 10,000 findings)
  H->>S: Authenticate (token hash in ci_runs or ci_run_tokens, unexpired)
  H->>H: path id equals run id else 404, Idempotency-Key claim (24 h)
  H->>S: AcceptUpload(run, body, isToolExport, mapping pin)
  S->>S: CTIS - DecodeReport (bounded, 2.0 only) + ScopeReport, else 400
  S->>Q: Admit (tenant back-pressure), StagePart sealed per tenant
  S->>Q: Commit job ci_results, route per repository, ReserveRunReport (200 max, not evaluated)
  H-->>J: 202 upload_id, Location
  W->>S: ProcessUploadJob
  S->>G: applyReport - ScopeReport again, binding ci_run, RequireAssetForFindings
  G-->>S: Output (sighted fingerprints)
  S->>S: RecordRunReport, tools, carried capabilities, image links, inline ignores, secret exposure, audit
  J->>H: GET results/<upload>?wait=10
  H-->>J: queued, processing, applied (counts, known) or failed (error_code)
```

`ScopeReport` moves every finding onto the run's repository (a scanned
container image's findings included), drops relationships, and replaces the
branch block with the run's: `cirun.ReportBranchName` (`pull/<n>`,
`merge-requests/<n>`, `fork/pr-<n>`), `is_default_branch` only for a
non-fork default-branch run, commit and base from the run. The ci_run
binding then writes `findings` (one per tenant and fingerprint) and
`finding_branch_occurrences` (see [shift-left-ci-scanning.md](shift-left-ci-scanning.md)
and [branch-only-findings.md](branch-only-findings.md)); a CI run never
resolves a finding. Before ingest every file path of the report (location,
related locations, data flow, stack frames, dependency locations) is made
repository-relative where the checkout directory can be found from the
repository's path (`relativizeWorkspacePaths`, `workspace_paths.go`), so the
runner's build directory never enters a finding key. A tool export is converted by the worker
(`applyExport`, each further converted report takes its own slot, given
back if the attempt fails). Permanent worker errors become fixed codes
(`classifyUploadError`); transient ones are retried by the queue.

### Verdict (`POST /api/v1/ci/runs/{id}/evaluate`)

```mermaid
sequenceDiagram
  autonumber
  participant J as openctem-ci gate
  participant S as cirunapp.Service.Evaluate
  participant DB as Postgres
  participant D as CIDecorationController (15 s)
  J->>S: scan_failures, capabilities, repo_policy
  alt run.Status evaluated
    S-->>J: storedVerdict (the first verdict is final)
  end
  S->>DB: ResolvePolicy (repository, strictest business unit, tenant, default, locks)
  S->>S: RepoPolicy.Validate + Tighten, requestRepoExceptions (default branch, verified, not fork)
  S->>DB: waitForUploads - SourceState every 250 ms, up to GateUploadWait 10 s
  alt uploads pending
    S-->>J: 503 INGEST_PENDING Retry-After 3 to 7
  end
  S->>DB: RunFindings, applyActiveRules, GateBaseline or baselineBranch occurrences
  S->>DB: ActiveOverride (only when run.CommitVerified), MissingExpectedCapabilities, RunFindingsOverCap
  S->>S: cirun.Evaluate (GateInput)
  S->>DB: SaveVerdict (refused if a report landed or an upload is pending - judge again, 3 attempts)
  S->>DB: RecordRunOutcome, RefreshPipeline, audit ci_run.evaluated (+ ci_gate_override.used, admin alert)
  S-->>J: verdict, reasons, links
  D->>DB: pending decorations (8 attempts max)
  D->>D: GitHub check run OpenCTEM gate + comment, or GitLab commit status
```

**What a verdict lists** ([spec](../specs/ci-gate-reason-lines.md),
`cirun.listFindings`). Reasons about the run itself (a scan that failed, results
that did not arrive) are always listed. Findings take at most 50 lines. A
library at one installed version is one line (`count`, `package`,
`package_version`, `fixed_version`). New findings come before old ones, blocking
before not blocking, then secret, known exploited, code, infrastructure,
library, then severity. The summary counts findings, never lines, and
`not_shown` says how many no line shows; a reason with the code `not_shown`
says it in words, with the link to the list, for the runners in use. The merge
request comment shows 20 lines and counts what it leaves out the same way. Code
that needs every finding that blocked reads the run's snapshot
(`JudgeSnapshot.Blocked`), never the reasons.

The job exits 0 on pass, 1 on fail and 2 when it cannot trust the result
(gate unreachable without `--fail-on`, or a local failure). The job asks again
on `INGEST_PENDING` within `OPENCTEM_GATE_WAIT` (default 10 minutes).

### What a scan did

One tool can do several scans: dependencies, infrastructure code, images.
Coverage, the expected scans of the gate and a failure carried from an earlier
attempt therefore never ask what a tool could do. They read the tool's label
on the run (`ci_runs.tools[]`): `sources`, what its reports were filed under,
and `stated`, true when every report named the one technique it ran.
`internal/infra/postgres/ci_scan_evidence.go` holds the one rule:

| Label | Answer |
|---|---|
| stated | the sources are done, everything else is not |
| not stated, a tool of one capability | that capability is done |
| not stated, a tool of several | not known |
| the capability is in `failed_capabilities` | not done |

Without a stated technique the source is a guess from the tool's name. Labels
from before the mark: trivy and grype were always filed under `container` when
they did not say, so a label of theirs without it was stated.

A sensor's scan is read the same way from the header of its report: the
capability of the task, else the one technique its tool names.

Coverage answers `unknown` only when nothing proves the scan and the last run
of that tool in the pipeline did not say. What is stated is the job's own
claim: this rule prevents honest mistakes, it does not prove a scan.

### Refusal reasons

What a refused job and the organization's administrators are told, without
telling a stranger anything about the organization's configuration:

| Refusal | Job (`POST /api/v1/ci/oidc/exchange`) | Organization |
|---|---|---|
| Token did not verify, or no enabled configuration has its issuer | `401 CI_TOKEN_NOT_TRUSTED`, generic text | Not in the audit log (an anonymous caller must not fill it). A bounded record per tenant, issuer, reason and cause (`ci_unverified_refusals`): issuer (kept only when a plain https address of at most 255 characters and, for `no_configuration`, close to an issuer the tenant configured: same host or same path; any other issuer is stored as "" so made-up issuers share one row), reason `no_configuration` or `not_verified` (with its cause, below), first and last time, count. They describe a period: a refusal after 7 days without one starts a new period. Written only for a tenant that has a trust configuration, at most once per 30 seconds per (tenant, issuer, reason, cause) per server (repeats are counted); a signed refusal of a self-managed issuer is written at once, so its count is exact, at most 20 new keys per tenant and hour per server, at most 20 rows per tenant (a full tenant takes a new row only in place of one not seen for 7 days, so an anonymous caller cannot push a real record out). Of a signed refusal of a self-managed issuer the audience and the repository of the last token are kept as plain text of at most 255 bytes, for whoever may change CI; no other token contents |
| Token signed by the issuer but refused for its audience, times, lifetime or claims | Self-managed issuer: `401 CI_TOKEN_AUDIENCE_MISMATCH`, `CI_TOKEN_EXPIRED`, `CI_TOKEN_CLOCK_SKEW`, `CI_TOKEN_LIFETIME_TOO_LONG` or `CI_TOKEN_CLAIMS_MISSING`, with what to change and only the token's own values (its `aud`, `iat`, `exp`) and the platform's time, never the configured audience. These classes are decided only after the signature verified (`cirun.VerifyCause`), so only the issuer's own jobs learn them. A token with a wrong audience that expired as well is told both, as `CI_TOKEN_AUDIENCE_MISMATCH`. Hosted issuer, a bad signature or any other failure: the generic `CI_TOKEN_NOT_TRUSTED` | Same record, reason `not_verified` with the cause: `audience`, `expired`, `not_yet_valid`, `lifetime`, `claims`, `signature` or `unknown` |
| Issuer keys unavailable | `503 CI_ISSUER_UNAVAILABLE`. Self-managed issuer: `details.cause` and a message per class: `blocked_address`, `dns`, `tls`, `timeout`, `issuer_mismatch`, `discovery_invalid` (the issuer answered but its discovery document or key set is unusable: a `jwks_uri` that is not https or on another host or port, unreadable JSON, no usable key; usually GitLab's `external_url` behind a reverse proxy), `http_status`, `key_not_found`, `unreachable`. Hosted issuer (`cirun.SharedIssuer`: GitHub, gitlab.com and the other shared services): a generic retry message, no class. Never an address | Same record, reason `keys_unavailable` with the cause |
| Verified, refused by a rule | `401 CI_TOKEN_NOT_TRUSTED`. Self-managed issuer: the rule in plain words and the token's own value that did not match (pipeline file, ref, repository, group, environment, event), `details.reasons`. Hosted issuer: the generic text only, no `details` (anyone can mint a verified token there, and the rule kinds would map the organization's trust rules). Never the configuration's name or listed values | Audit row `ci_run.token_refused` with the codes, the token's issuer, owner, environment and pipeline definition, and which configuration refused with which code (`configs`) |
| After admission (binding, pin, cap, ...) | `401 CI_TOKEN_<reason>` | Audit row, as before |

A CI server that keeps sending signed tokens the platform refuses raises the
alert `ci.token_refusals`: one cause reaches 20 in its period and the last one
is less than 30 minutes old. One alert per CI address (`signedRefusalAlerts`),
held until 24 hours pass without a refusal. It names the connection, or the
address and every connection when several use it, and never an audience.
Tokens nobody signed never count, and shared services raise nothing, because
anybody can send their signed tokens. Spec:
[ci-wrong-audience](../specs/ci-wrong-audience.md).

The audience is compared after the signature and the issuer verified, without
a space, tab or line break at either end, and in the default form also around
the organization id (`cirun.NormalizeAudience`): a pasted id often brings one,
and the id itself is trimmed where it is read. The value still has to be equal.
Connections are saved in the same form, and everything after the check uses the
connection's audience, not the job's spelling of it.

The cause class comes from the error chain (`cirun.IssuerCause`): the OIDC
client wraps its fetch errors (`%w`), the outbound guard's
`ErrBlockedDestination` and `ErrUnresolvable`, TLS and x509 errors, timeouts,
and the client's own `ErrIssuerMismatch` and `ErrHTTPStatus`.

API for the CI/CD page (CI write, `scans:ci:write`):

- `GET /api/v1/ci/trust-refusals`: verified refusals from the audit log, now
  with `id`, `issuer`, `owner`, `environment`, `workflow_definition` and
  `configs` (`[{id, name, code}]`). Each refusal also carries `now`, the
  refusal judged again with the tenant's current configurations (display
  only, nothing is admitted): `{state: admitted|refused|unknown, reasons,
  config_id, config_name, rule, value}`. The record keeps the normalized
  claims the rules read (`metadata.claims`, version 1: ref, branch, pull
  request, ref_protected, event, environment, pipeline definition, repository
  id, organization, audience, issuer; no jti, no personal claims), and
  `cirun.RejudgeRefusal` runs `Rules.Admit` on them for the configurations of
  the token's issuer, provider and audience, in the exchange's order. Older
  records (no `claims`) are rebuilt for GitHub and GitLab only, through the
  provider's claim parser, with unknown values taken at the value that admits
  less. They are judged by the configurations that refused them while one of
  those is left; when none is (records written before `configs` and `issuer`
  were kept, or a configuration deleted and created again), by every enabled
  configuration of the provider and issuer, and a record without its issuer
  takes the provider's one issuer (two or more issuers: `unknown`). An
  admission is trusted; a refusal is trusted only when its rule reads what
  the record kept (branch and tag, owner, repository, event, fork; the
  environment and pipeline definition when the record has its issuer),
  otherwise it reads `unknown` (for example a protected-branch rule, whose
  input old records never kept). Causes no rule decides (replay, missing
  claims, approvals, caps) are always `unknown`. The console lists only
  `refused` jobs of the last 7 days under "Still refused"; older ones fold
  under "Older", rule refusals it cannot judge again under "Cannot be checked
  again", and admitted ones (or old records whose branch or project the
  configuration's rules already admit) under "Allowed by the current rules".
  A fix button never offers an entry the configuration's rules already hold
  or already match (`refusalFixes` with the rules it edits). `unverified`
  holds the answer of the next address, so the notice above Pipelines needs one
  read; its `configured_issuers` are empty when nothing was refused.
- `GET /api/v1/ci/trust-refusals/unverified`: `{data: [{issuer, reason, cause,
  signed, first_seen, last_seen, count, nearest_issuer, difference}],
  configured_issuers: [{config_id, name, provider, issuer, enabled,
  last_used_at}]}`; `last_used_at` (the last accepted job) needs
  `scans:ci:read` as well;
  `difference` is `trailing_slash`, `case`, `scheme`, `host` or `path`.
  The console lists them under **Connections > Tokens refused before
  verification**, one row per issuer, reason and cause with a plain-words
  fix (an unknown reason or cause gets the reason's generic fix, never the raw
  code), and for `no_configuration` the nearest configured issuer and how it
  differs. For a wrong audience it shows the audience of each connection on
  that address with a Copy button; the list itself returns none. The status
  sentence, the connection's row and panel and the notice above Pipelines warn
  when the last signed refusal is newer than the connection's last accepted
  job. A failed load shows an error, never "nothing refused".
- `PUT /api/v1/ci/trust-configs/{id}` (re-verification when the organization requires it) takes `expected_updated_at`,
  the `updated_at` the caller read. A change made from an older version is
  refused with 409 and `details: {reason: "changed", current: <the
  configuration now>}`, and nothing is written; the console shows "Someone
  else changed this connection" with Reload. Every change of a configuration
  (an edit, an "allow" fix, a new-repository decision) is also a guarded
  read-modify-write: the stored update applies only while `updated_at` is
  still the version that was read (`UPDATE ... WHERE tenant_id AND id AND
  updated_at = $read`), so two changes racing never silently undo one
  another. Another tenant's id answers 404, never 409.
- `POST /api/v1/ci/trust-configs/{id}/allow` (re-verification when the organization requires it): `{refusal_id}` names
  a verified refusal (`GET /ci/trust-refusals`, `data[].id`), read for the
  session's tenant (another tenant's id is not found). Only when this
  configuration refused it with exactly `workflow_not_allowed` or
  `ref_not_allowed` (rules checked after the organization, owner and
  repository rules, so the token passed those) is the value taken from the
  record and added to Pipeline definitions or Branches and tags; anything
  else answers 400. On an all-projects configuration (`rules.all_repositories`,
  which skips the owner and repository rules) the refusal's project must be
  approved on it first (its Owners or Repositories name it), otherwise 400: a
  stranger's project can produce these refusals and must not widen the rules
  of every approved project. The caller never supplies the value. An ordinary audited
  change of the configuration (`changed: false` when it was already listed);
  the answer names the `kind` and `value` added.

### Every project on this GitLab (`rules.all_repositories`)

A trust configuration of a self-managed GitLab may accept every project of
the instance without naming its groups. Refused for gitlab.com (and its
subdomains), the hosted GitLab services jihulab.com and gitlab.cn, every
GitHub issuer (including `*.ghe.com` data residency) and every other
provider: on a shared issuer it would admit anyone in the world
(`cirun.SharedIssuer`, checked when the configuration is saved). A
self-managed GitLab with open sign-up has the same exposure; there holding
new projects for approval (below) is the switch to turn on.

Risk: any user of the instance can create a personal project and protect its
branches, so "protected branches only" does not stop them. Blocking work is
something an organization turns on, never the default (research 549, owner
decision 2026-12-17), so a new project is accepted automatically, and what
protects the organization is that every acceptance is bound, recorded,
audited and reversible:

- A project seen for the first time is a **new repository**. What happens is
  `rules.new_repositories`:
  - `accept` (the default, also when the field is absent): the project is
    **accepted automatically**. Its row in `ci_trust_new_repositories` is
    written with state `approved`, `decided_by = automatic`, and the
    verified `project_id`, `namespace_path` and `namespace_id` of that first
    sighting. Its runs are admitted and imported, it is audited once as
    `ci_trust_config.repository_auto_approved` (project, group, the ids, and
    `policy = accept`), and it joins scope when the configuration manages
    scope (below). It is not added to the configuration's Repositories (the
    configuration stays small). A row already pending from a time the
    configuration held new projects is accepted on the project's next run,
    bound to the ids of its first sighting. At most 500 accepted projects per
    top-level group and 2000 per configuration; past either a new project
    waits for an administrator as under `hold`, and the list says why
    (`accepted_full`). A project whose pipeline already ran under the
    configuration, with the same project id, goes on. A waiting project is
    accepted on its next run once there is room again.
  - `hold` (the opt-in, "Hold new projects until an administrator approves
    them"): the project is recorded as pending with the same verified ids and
    refused with `CI_TOKEN_REPOSITORY_PENDING_APPROVAL` until an
    administrator approves it. At most 25 pending projects per top-level
    group and 500 per configuration: one instance user creating many projects
    or personal namespaces fills only their own group's list. Past either
    bound a project is refused without being listed, and the list names the
    full groups (`full_groups`) or says the whole list is full (`list_full`).
    A project accepted automatically before the switch to `hold` stays
    accepted.
  - The legacy `admit_new_repositories` switch is no longer read by the
    exchange; the upgrade of existing connections reads it once.
- Acceptance and approval bind to what was seen. A project accepted
  automatically, or approved by an administrator, keeps its row with the
  `project_id` seen: its runs must carry that id, or they are refused with
  `CI_TOKEN_REPOSITORY_BINDING`, whatever the mode (a project that takes the
  path over is never accepted under the old project's row). Approving pins
  each covered namespace to the `namespace_id` its pending projects were seen
  with (an existing pin to another id, or sightings that disagree, refuse the
  approval). When the configuration no longer lists a project an
  administrator approved, its next sighting makes it new again with the new
  ids.
- Approving a project adds it to the configuration's Repositories; approving
  a whole group adds the group to Owners, approves its pending projects at
  once, and admits every current and future project of the group with no
  further approval (a group already approved never produces a new item
  again).
- Scope: approved groups and projects, and projects accepted automatically,
  become scope patterns (`ScopePatternsWith`) when the configuration manages
  scope. A repository scope entry authorizes code scanning of that
  repository only, never a network probe. The entry of a project accepted
  automatically is created by the platform on the organization's behalf
  (scope actor `Automatic`, under the organization's scope approval rules:
  it waits for approvers when the organization asks for approvals), because
  the administrator who saved the configuration with "Trust and add to
  scope" held scope write. Turning manage scope on for a configuration that
  accepts new projects counts as widening scope and needs scope write.
- Blocking a project or a group refuses it at once
  (`CI_TOKEN_REPOSITORY_BLOCKED`), takes it out of the configuration and out
  of scope (a project accepted automatically too; a blocked group's accepted
  projects leave scope with it), and lists it as blocked; unblocking makes it
  new again (accepted again on its next run under `accept`). A block wins
  over an approved group.
- A block names a project or a group, not only its path. A blocked project is
  matched by its path or by its verified `project_id`; a blocked group by its
  name, by the `namespace_id` of the namespaces seen in it, and by the
  `project_id` of the projects seen in it. Renaming or moving either does not
  lift the block. The ids come from the configuration's own rows, runs and
  pipelines when those name one project, else from the next refused run
  (`known_project_ids`, `known_namespace_ids`: at most 1000 each per group).
  - The blocked path stays blocked for every project that uses it, also a
    different one that takes it later: a project deleted and created again has
    a new id, so admitting it would be a way round the block. Unblock lifts
    both. That other project never replaces the id the block has.
  - A project moved out of a blocked group stays blocked until an
    administrator approves it by its new path or unblocks the group. A group
    whose own namespace ran under a new top-level name is matched by that name
    too (`seen_as`, shown in the list), so its new subgroups are covered. Until
    then a subgroup never seen before is not: a token carries the id of the
    direct namespace only.
  - Ids belong to the configuration. Another connection that admits the
    project is not affected, and changing the issuer drops the ids and keeps
    the paths.
- The one-click fix of a refused branch or pipeline file
  (`POST /trust-configs/{id}/allow`) works for a project the configuration
  would accept: approved, accepted automatically, or not seen yet while the
  configuration accepts new projects (its next run is accepted anyway). A
  blocked project or group never passes, and while the configuration holds
  new projects a project it has not approved is refused
  (`approve the project first`).
- Approving a whole group trusts its name, not an id: a GitLab token carries
  no top-level group id, only the id of the project's direct namespace. The
  approval pins the namespaces already seen in the group's pending rows, so a
  group renamed or re-registered afterwards is refused for those names, but a
  subgroup never seen before (`acme/new`) is pinned on its first use and
  admitted if the top-level name has changed hands. Prefer approving single
  projects where the group's owners can change.
- A scope entry a configuration keeps cannot be changed or removed in Scope:
  `409 CI_TRUST_MANAGED` lists the configurations in `details.connections`
  (`id`, `name`), and the row's action opens the configuration on New
  repositories (`/ci-cd?tab=connections&connection=<id>&connection_tab=newRepos`;
  its rules when it has no such tab). A block holds in one configuration
  only; the confirmation says so when another one of the same provider is on.
- A user allowed to create top-level groups (the self-managed default) can
  create many projects. Under `accept` they are accepted and listed (block
  the group in one decision); under `hold` they fill the pending list (500
  rows, 25 per group, 10 notices per hour). Existing decisions are
  unaffected; watch the held-back count in the notice.
- Approval is never guessed from the namespace: a GitLab token does not say
  whether a namespace is a group or a personal namespace.
- Saved with all_repositories, a new configuration turns on "Tell
  administrators when a project of a new group appears"; so does an existing
  configuration when an edit switches it to all_repositories (later edits may
  turn it off) (`notify_new_groups`: in the app and on the organization's
  channels subscribed to `ci.new_repository_group`, once per group, at most
  10 per configuration and hour per server; the first notice after a busy
  hour says how many were held back). Under `accept` the notice says the
  project was accepted and how to block it. Every other rule stays as the
  request sends it: "Protected branches and tags only"
  (`require_protected_ref`) is off unless an administrator turns it on.
  Branch handling protects the organization either way: a finding seen only
  on a feature branch stays out of exposure views until a counting branch
  sees it, a baseline is taken only from the default or a protected branch,
  and a run closes only what its own branch reported
  (`branch-only-findings.md`, "Invariants" below).
- Approving or blocking changes the configuration's owners or repositories.
  That keeps the owner pins of every name still listed: only the pins of
  names no longer listed are dropped (any configuration, not only this kind).
  A routine approval therefore never lets a group renamed on the instance
  and registered again by someone else take its old name over.
- The trust preview reports the same step as the exchange: a project the
  draft does not approve is admitted with `pending_approval` (accepted on its
  first run) or, when the draft holds new projects, refused as pending
  approval. The configuration's response carries a plain-words warning
  (`warnings`).

Console: for a self-managed GitLab (any address but gitlab.com) the trust
form has one switch, "Accept every project on this GitLab", for a new or an
existing connection. Turning it on asks first (any user of the instance can
create a project; new projects are accepted automatically, bound to their
project id and listed with a Block button; holding them is the switch under
More rules) and explains the mode while it is on; owners and repositories
become optional and hold what was approved by hand. Turning it off keeps the
approved names as the connection's list (at least one is needed). "Hold new
projects until an administrator approves them" (`new_repositories`) and
"Tell administrators when a project of a new group appears"
(`notify_new_groups`) are folded under More rules (opened when holding is
on). A new connection of a self-managed GitLab accepts everything its
tokens verify for: the setup wizard starts on "Every project on this GitLab,
new projects accepted automatically" (only the address is needed) and
"Every branch, merge requests included"; naming groups or projects ("Tighten:
only groups or projects I name"), "Only protected branches and tags",
"Tighten: protected branches and tags only" and "Tighten: hold new projects
until an administrator approves them" are the tighter choices. On a shared
issuer (gitlab.com, github.com, Bitbucket Cloud, the other hosted CI
services) anyone can run pipelines, so a connection names the organization's
own group or organization (a floor: `cirun.SharedIssuer`), and everything
inside it is accepted; the wizard and the form say so in one sentence.

A job refused as `repository_pending_approval` offers "Approve this project"
and "Approve its group" in the Health tab, which open the confirmation in New
repositories. The refusal is judged again (`RejudgeRefusal`, display only):
it reads as allowed once the project or its group is listed or the
connection accepts new projects, and the store adds what the rules cannot
see (a project blocked since stays refused as `repository_blocked`; a
project accepted automatically under a connection that now holds new
projects reads as allowed). Every refusal code the server records has a web
reason and fix in both languages (`refusal-codes-text.test.ts`). The
API refuses the mode on a shared issuer whatever the form shows. The
connection's sheet has a **New repositories** tab (CI write): pending
projects by group, projects accepted automatically (with Block), blocked
items and the approved names; every decision asks first, with the full path
(and, for a project, how many of its jobs were refused), and approving a
whole group shows the group takeover warning above. A failed load shows an
error, never "nothing waiting".

API (CI write, `scans:ci:write`; decisions need a recent sign-in):

- `GET /api/v1/ci/trust-configs/{id}/new-repositories`:
  `{all_repositories, new_repositories: accept | hold, pending: [{group,
  full, projects: [{name, first_seen, last_seen, count, project_id,
  namespace_id}]}], accepted: [{name, group, first_seen, last_seen, count,
  project_id, accepted_at}], blocked: [{kind, name, blocked_by,
  blocked_at}], approved_groups, approved_projects, list_full, full_groups}`.
- `POST /api/v1/ci/trust-configs/{id}/new-repositories/decisions`:
  `{decision: approve | block | unblock, items: [{kind: project | group,
  name}]}` (1 to 100 items, so several projects or groups are decided
  together); answers the list as above. Audited as
  `ci_trust_config.new_repositories_decided` with its items, plus the
  ordinary `ci_trust_config.updated` with before and after when the
  configuration's lists change.

## Request chains

| Route | Chain |
|---|---|
| `POST /api/v1/ci/oidc/exchange` | per-address limit (600/min) → per pipeline identity limit (60/min per organization + token issuer at one address; claims read unverified, only to pick the bucket), both counting refused attempts only → handler (32 KB body, unknown fields refused). Both in the shared store; see "Exchange rate limit" below |
| `POST /api/v1/ci/trust-configs/preview` | session tenant chain → `scans` module → `scans:ci:write` → per-person limit (10/min) |
| `POST /api/v1/ci/runs/{id}/results` | per-IP limit (10/s, burst 100; a valid run token gets its place back at once) → `AuthenticateRun` (token hash lookup, path id = run) → per-run limit (2/s, burst 30) → ingest per-tenant limit (20/s, burst 40, when rate limiting is on) and concurrency cap (8 per tenant) → body 50 MB as sent → decompression (`gzip`/`zstd`, at most 20 MB compressed, 100 MB decompressed, ratio 200) → stored sealed, `202` (see "Uploads are applied by the ingest worker") |
| `GET /api/v1/ci/runs/{id}/results/{report_id}` | per-IP limit → `AuthenticateRun` → per-run limit; `wait` at most 10 s (`ingestqueue.MaxWait`) |
| `POST /api/v1/ci/runs/{id}/baseline-diff`, `/evaluate` | per-IP limit → `AuthenticateRun` → per-run limit |
| `/api/v1/ci/{settings,trust-configs,runs,pipelines,coverage,gate-policies,gate-settings,gate-baselines,gate-overrides,trust-refusals,code-scanning}` | session tenant chain (`buildTokenTenantMiddlewares`) → `scans` module → `scans:ci:*`; `PUT /settings`, `POST`/`PUT /trust-configs`, `POST /trust-configs/{id}/allow`, `PUT /gate-baselines/{id}` and `POST /gate-overrides` add step-up |

### Uploads are applied by the ingest worker

An upload is stored and answered `202` with `upload_id` and
`Location: /api/v1/ci/runs/{id}/results/{report_id}`; the ingest worker applies
it from the `ingest_jobs` queue (kind `ci_results`), exactly as the request
used to ([RFC-122 §6a](../rfcs/RFC-122-ingest-receipts.md)). At accept a CTIS
report is decoded (bounded) and must name only the run's repository (400
`REPORT_OUT_OF_SCOPE`), and the run takes a report slot (409 after the verdict
or past 200 reports); a tool export is converted by the worker. The raw body
is stored sealed per tenant in `ingest_payloads` and deleted once applied.
The same body sent to the run again is the same upload
(`Idempotent-Replayed: true`); `Idempotency-Key` uses the durable store
(24 hours, 503 when the store is down).

`GET .../results/{report_id}?wait=10` answers `queued`, `processing`,
`applied` (with the counts and `known`) or `failed` with a fixed
`error_code` (`unreadable`, `not_storable`, `too_large`, `report_out_of_scope`,
`run_evaluated`, `payload_unavailable`, `apply_failed`). `not_storable` is a
report that was valid when it was accepted and was refused when it was stored:
a fault of the platform, with the reason in the server log.

The verdict waits for the run's uploads: `POST .../evaluate` waits up to 10 s
(`cirunapp.Config.GateUploadWait`) and answers `503 INGEST_PENDING` with
`Retry-After` (3 to 7 seconds) while one is still being applied; the runner
asks again. Saving
a verdict is refused while any upload of the run is pending (the update
checks `ingest_jobs`), so a verdict never covers part of the results. An
upload that failed for good fails the run with `upload_not_applied`, whose
message says in words why the results were not stored and what to do.

Waiting is bounded. The verdict and upload status calls that wait on one
server share one query loop (every 250 ms). At most one call of a run, 50 of
an organization and 200 of a server wait at once. A further verdict call with
uploads still pending is answered `503 INGEST_PENDING` at once, a further
status call gets the current status, and both are asked again. A failed query
of the shared loop fails no call: it is tried again at the next step.

A gate that must not be passed has to require the platform's check (or run the
job with `OPENCTEM_ON_UPLOAD_ERROR=fail`), not rely on the job's exit code
alone.

Before a report is stored the platform cuts it to what the run may write: only
the run's repository, and off the default branch not the package list
([software components](software-components.md)). What is taken out takes its
references with it (`ingest.DropDanglingRefs`), since a finding that names a
package no longer in the report makes the whole report invalid. The finding
keeps its own package, versions and dependency chain.

`GET /repositories/{id}/branches` says per branch whether its number of
findings can be compared with the default branch's (`comparable`,
`not_comparable_reason`): a pull or merge request scans only its change, and a
run whose results were not all stored shows fewer findings than the code has.
While the last run of the branch, or of the default branch, has no result yet,
the answer is not known (`not_judged`, `default_not_judged`).

### Exchange rate limit

Hosted CI runners put many customers behind one egress address, so one strict
budget per address let one busy fleet, or an attacker on the same runners,
throttle every other organization's jobs. The exchange counts instead:

- per address, 600 a minute, counted before the body is read;
- per organization (`tenant_id`) and token issuer (`iss`, read without
  checking the signature) at that address, 60 a minute. The claims only pick
  a bucket and grant nothing; invented ids get fresh buckets but stay inside
  the address backstop. The address is part of the key so that someone who
  knows an organization's id (it appears in public pipeline files) cannot use
  up that organization's budget from elsewhere with junk tokens naming it.
  A request whose body or token cannot be read falls in one bucket per
  address.

Only refused attempts stay counted: a sign-in answered 2xx gives its place
back in both limits, and one refused by the organization's limit does not stay
counted against the address (unless its body took more than a second to
arrive). The address place is taken before the body is
read; over the address limit at most 150 bodies of one address and 200 of a
server are read at once, each within 3 seconds. Over either limit, a sign-in is still admitted
when the organization registered the token's issuer and the token passes that
trust configuration with keys the server already holds. This check makes no
network request, runs at most 8 at once per server (4 per organization), and
waits at most 2 seconds for a place. Every other over-limit sign-in is `429`
with a spread `Retry-After`. A server that has just started holds no keys yet.
Without Redis each server counts in its own memory.

Both need the real client address: behind the built-in gateway and a front
proxy, set the gateway's `OPENCTEM_TRUSTED_PROXIES` (and
`OPENCTEM_CLIENT_IP_HEADERS` behind a Cloudflare Tunnel).

Every `429` of these chains and of the ingest limits, and the `503` at the
server's concurrency cap, carries `Retry-After` with a random spread, at most
120 seconds. Refused uploads of one organization are told different seconds,
one turn for each upload its limit allows.

Budgets beyond the chains: at most 200 reports per run (`cirun.MaxRunReports`,
`409`), at most 300 runs per pipeline per hour (`cirun.MaxPipelineRunsPerHour`,
or the trust configuration's own `rules.max_runs_per_hour`, 10 to 5,000:
`TrustConfig.RunsPerHourCap`; refused at the exchange and audited
`pipeline_rate`, the job told the cap and the fix), 100,000 recorded
findings per run (`cirun.MaxRunFindings`). A run that sights more is marked
`ci_runs.findings_over_cap` and its gate fails with `too_many_findings`; it is
never judged on the first 100,000 only. Warn mode and a break-glass still apply
to it like any other blocking reason.

## Data model

- `ci_trust_configs`: per tenant; `rules` JSONB (owners, repositories, refs,
  environments, events, fork and protected-ref switches); `key_source`
  (`fetch` or `pasted`), `signing_keys` (the pasted public JWKS, 64 KiB at
  most, validated by `oidc.ParseStaticJWKS`), `signing_keys_updated_at` and
  `last_key_id` (migration `ci_trust_signing_keys`, RFC-051 §3.2).
- `ci_runs`: per tenant, composite FK to the tenant's repository asset
  (cascade) and to its trust configuration (`(tenant_id, trust_config_id)`,
  `SET NULL (trust_config_id)`: deleting a configuration keeps its runs as
  history). Token hash (unique) and expiry; verdict and its JSON detail; the
  provider's run id, attempt and job id (`external_job_id`, now in
  `001146_baseline`) from the verified claims.
- `ci_run_findings`: `(run_id, fingerprint)`; the gate joins it to `findings`
  of the run's asset.
- Aggregate runs (RFC-051 §4.1, migration `001220`): `ci_runs.aggregate`
  marks the run shared by the parallel capability jobs of one pipeline run:
  one per pipeline, external run id and commit, whatever the attempt
  (`evidence_union`, `idx_ci_runs_pipeline_run`, migration
  `002184_ci_run_evidence_union`). It is the only unique index matching these rows:
  the older attempt-keyed `idx_ci_runs_aggregate_open` covers only runs from
  before it (`NOT evidence_union`), so concurrent joins fall back to
  `ON CONFLICT DO NOTHING` instead of a unique violation. A later attempt re-opens it and carries the
  verdict's failed capabilities (`carried_failed_capabilities`, each cleared
  only by a report of that capability) and its scanner failure count
  (`carried_scan_failures`, cleared by the next upload). A re-opened run
  keeps its verdict for the commit and pull request checks. Its upload tokens are in `ci_run_tokens`
  (`token_hash` primary key, composite FK `(tenant_id, run_id)` to the run,
  cascade; the job id; expiry), one per job exchange; it keeps none in
  `ci_runs.token_hash`. Token lookup reads `ci_runs.token_hash` first, then
  `ci_run_tokens`.
- `ci_oidc_replay`: `(issuer, jti)`, global. A provider that sends no `jti`
  (Bitbucket, CircleCI, Jenkins) is recorded under `sha256:<token hash>`.
  Each row keeps the organization, the token's SHA-256, the run it opened or
  joined and an exchange count (migration `002137`): the same token again
  (at most `cirun.MaxTokenExchanges` = 5 times) gets a token for that run,
  added to `ci_run_tokens` (`internal/app/cirun/reexchange.go`).
- `ci_runs.commit_verified` (migration `001261`): false when the provider
  signs no commit and the run's commit is the job's report; such a commit
  never matches a break-glass.
- Providers: `github`, `gitlab`, `azure_devops`, `bitbucket`, `circleci`,
  `jenkins` (the `ci_trust_configs` and `ci_pipelines` CHECKs, migration
  `001261`).
- `ci_gate_policies`: one per scope. A repository policy names
  `repository_asset_id`, a business-unit policy `business_unit_id`, each a
  composite FK (cascade); the repository's policy follows it on asset merge
  (the kept repository's own wins). The API keeps `scope_type` + `scope_id`.
  Per-field layering (RFC-096, migration `002196_ci_gate_policy_layers`): `fields`
  lists what a business unit or repository policy sets (the rest is
  inherited; the organization sets all), `locked_fields` (organization and
  business unit) are fields no layer below may loosen, and a repository
  policy carries `reason` and an optional `expires_at`. The gate baseline
  settings (`baseline_on_first_run`, `baseline_grace_days`,
  `baseline_secrets_block`) are policy fields too, and so is `fail_on_outage`
  ([ci-fail-on-outage.md](../specs/ci-fail-on-outage.md)), which the token
  exchange answers when the policy blocks. `cirun.Resolve` builds a
  repository's effective policy with the source of every field; the gate
  and `GET /api/v1/ci/gate-settings/{id}` both use it.
- `ci_gate_baselines` and `ci_gate_baseline_findings`: one gate baseline per repository (tenant, repository
  asset), and the fingerprints it holds. Written only by `PUT /api/v1/ci/gate-baselines/{id}`
  (`scans:ci:policy`, re-verification when the organization requires it, audited high); a default-branch run is judged against it only (RFC-051 §6.2).
- `ci_gate_overrides`: per tenant, composite FK to the repository asset. The
  creator is `created_by` (a user id); its email is read from `users` when the
  override is read and is never stored, and the gate verdict (printed in CI
  logs) names no person.
- `ci_pipelines`: per tenant, unique `(tenant, provider, issuer,
  external_repo_id, workflow_path)`, composite FK to the repository asset
  (cascade; moved by asset merge). Holds the run summary the status is
  computed from (last run, fork run, default-branch and pull request
  verdicts, scanner failures, runner version, tools, median and schedule
  intervals, revocation, retirement). `ci_runs.scan_workflow_id` (composite FK)
  links each run.
- `ci_coverage_expectations`: one per `(tenant, repository asset)`, composite
  FK to the asset (cascade; moved by asset merge); the expected capabilities
  (empty = all four).
- `ci_alert_state`: one row per `(tenant, subject, kind)` while the alert's
  condition holds; the notification is sent when the row is created.
- `ci_pipelines.trust_config_id` carries the tenant like `ci_runs`
  (migrations `001144` and `001145`, now in `001146_baseline`).

### Retention

The CI retention job (`internal/app/cirun/retention.go`,
`controller/ci_retention.go`, hourly, one replica) walks the tenants with a
pipeline or a trust configuration and, per tenant, in bounded batches:

| Data | Kept | Rule |
|---|---|---|
| `ci_runs.token_hash` | until the token expired an hour ago | cleared; the run stays |
| `ci_run_tokens` | until the token expired an hour ago | deleted; the run stays |
| `ci_run_findings` | 90 days | the fingerprints of older runs are deleted |
| `ci_runs` | 400 days | older runs are deleted (their fingerprints cascade) |

Each pipeline's latest run and its latest default-branch run are always kept,
whatever their age: the pipeline summary and the gate's baseline read them.
Retention only makes the stale-source logic more conservative (it never
touches a finding it cannot attribute to a run).

### Naming rule

- `ci_*` tables hold facts that exist because a CI workload proved its
  identity with its provider's OIDC token: trust, pipelines, runs, the run
  gate, CI coverage and alerts. No `ci_*` table is renamed.
- Facts that more than one producer can report get plain domain names and are
  reserved, not built: `deployments`, `artifacts`, `artifact_attestations`
  (and `environments` once an environment carries its own attributes). They
  will reference a CI run as one possible source.
- A definition is `<x>`, its executions `<x>_runs` (`ci_pipelines`,
  `ci_runs`). A CI run is not a scan run: it is never dispatched, has its own
  credential and its own verdict, and lives in `ci_runs`, not `scan_runs`.

### Duplicate repository assets (`repomerge`)

One repository could be two assets of a tenant: repository import named it
`org/repo` and CI `github.com/org/repo`, or a rename or transfer made CI create
a second asset while the first kept the findings, branches, gate policy and
coverage expectation. `repomerge` (`internal/tools/repomerge`, in the API image as
`/app/repomerge`; `internal/infra/postgres/repository_merge.go`) finds, per
tenant, assets that are one repository:

- the same repository id on the same host (`asset_repositories.repo_id`, host
  from the web or clone address);
- `host/path` and `path` whose extension's address is on that host;
- a CI pipeline keyed by the code host's repository id (GitHub, GitLab,
  Bitbucket) whose runs sit on another asset than the pipeline does now.

Each group is merged into its oldest asset by the asset merge
(`mergeAssetReferences`: every reference moves, findings are re-keyed and
folded, same-named branches are joined, one gate policy and one expectation
per repository, the kept one first), logged in `asset_merge_log`
(`repository_identity`), and the kept asset takes the current `host/path`
name. One transaction per repository, which first locks every asset of the
group (`FOR UPDATE`): a run, finding or branch written meanwhile either
commits first and moves with the rest, or waits and fails its foreign key;
it is never left on a duplicate and lost to its delete. Idempotent.

An applying run writes one `assets.merged` entry in each tenant where it merged
assets (counts, the run id, actor `repomerge`); a dry run and an untouched tenant
write none.

A repository whose duplicates carry several gate policies is refused
(`gate_policy_conflict`, listed by the dry run): keeping the wrong one would
loosen its gate. With `-resolve` it is merged keeping the policy at least as
strict as every other on every setting (`cirun.StrictestPolicy`); when the
policies are stricter on different settings it is never merged
(`gate_policies_incomparable`) and an administrator settles it first.

```
repomerge                  # dry run, every tenant (read-only connection), aggregate counts only
repomerge -tenant <id>     # one tenant
repomerge -apply           # merge
repomerge -json            # report with asset ids
repomerge -apply -resolve  # also merge repositories with several gate policies, keeping the strictest
```

### Exchange and pipeline flow

How `createRun` (`internal/app/cirun/service.go`) registers the pipeline and
opens the run once `Exchange` admitted the token (the full exchange is under
"Flow" above):

```mermaid
sequenceDiagram
  participant S as cirunapp.Service.createRun
  participant DB as Postgres
  S->>S: PipelineKeyFromClaims (provider, issuer, repository id, workflow path)
  S->>DB: resolveRepositoryAsset (pipeline of that repo id, asset_repositories.repo_id on the host, host/path, else create)
  S->>DB: runDefaultBranch: an admin-set stored default; else GitLab's default_branch via the tenant's connection (2 s bound, per-process cache 1 h, failures 5 min), recorded on the repository (ReplaceDefaultBranch, source connection, audited; never over an admin default); else the stored default; else the trust default branch
  S->>DB: UpsertPipeline (pg_advisory_xact_lock per tenant, caps, adopts a legacy pipeline)
  S->>DB: CountPipelineRunsSince 1 h, refuse pipeline_rate at RunsPerHourCap (300)
  alt aggregate
    S->>DB: OpenAggregateRun + AddRunToken (ci_run_tokens)
  else single job
    S->>DB: CreateRun (pipeline_id, sensor_version from User-Agent, token hash)
  end
  S->>DB: RefreshPipeline (summary from its runs, fork runs excluded)
  S-->>S: ExchangeOutput (run, octci_ token)
```

**Default branch source.** `repository_branches.default_source` records who
made a branch the default: `admin` (the branch API; never replaced
automatically), `provider` (a code host import), `connection` (the GitLab
connection at a CI exchange) or `inferred` (a scan report or CI run flagged
it; ingest sets a default only when the repository has none). NULL on a
non-default branch and on defaults set before the column existed, which count
as replaceable. `BranchRepository.ReplaceDefaultBranch` locks the repository's
default row and the new one, refuses to replace an `admin` default, and only
touches branches of that repository. The GitLab answer cache is per API
process (an hour for an answer, five minutes after a failure): several
replicas each ask GitLab once an hour per project.

### Inline ignore comments and scanner ignore files

An inline ignore comment (`nosemgrep`, `noopengrep`, `nosem`) or a scanner
ignore file (`.semgrepignore`) in the repository is the author's claim, not a
decision. The CI job runs the scanner with `--disable-nosem` and
`--x-ignore-semgrepignore-files`, so such results are still reported (CTIS
`suppression.kind = in_source`), and the gate counts them like any other.
From a verified default-branch run, with repository files allowed by the gate
policy, each claim becomes a pending suppression request on the repository
asset (`accepted_risk`, 90 days): the inline rule and path, or each
ignore-file pattern (`metadata.properties.ignore_file_paths`) as a path-only
rule. Requests name the CI identity in `suppression_rules.requested_by_actor`
(`ci:<provider>:<login>`; `.openctem.yml` exceptions do too), write a
`created` row in `suppression_rule_audit` and one
`ci_run.exceptions_requested` audit event. At most 20 of each per upload; an
open request for the same rule and path is not duplicated. Branch runs
request nothing.
### Known decisions

A decision made on the platform holds on the next run of the same repository:

- **Gate.** `cirun.Decision` leaves out of the verdict (counted as
  `accepted`) a finding marked false positive or duplicate, accepted until
  its acceptance ends (an acceptance without an end is not honored), or covered by an approved, unexpired suppression
  rule. Rules are matched at evaluation time (`applyActiveRules`), so an
  exception approved after the finding was first seen (an `.openctem.yml`
  request) covers it; ingest only stamps findings created after approval. A
  pending request never counts. With the suppressions module off, rules do
  not apply.
- **Job output.** The state of an applied CTIS upload
  (`GET /ci/runs/{id}/results/{report_id}`) carries `known`: the indexes, in that report, of the results that carry such
  a decision, with the decision, the finding id, the finding's console link
  (`url`) and, for a result an approved rule covers, the rule's name
  (`rule_name`, at most 128 characters). No entry names a person. The job
  leaves them out of its counts and merge request report, keeps them in SARIF
  marked suppressed (justification: the decision, the rule and the link), and
  says how many it hid. It learns nothing about findings it did not report, and nothing about
  another repository or tenant; a lookup failure returns an empty list, so
  the job shows everything. The response stays small whatever the report's
  size: `known` lists at most 10,000 results (`cirun.MaxKnownInResponse`,
  lowest indexes first, about 1 MB), `known_total` counts them all and
  `known_truncated` is true when some were left out. A job that reads only
  `known` shows the rest of its results, which is safe; the gate judges every
  finding on the platform either way.
- **Identity.** The finding is the same when its key is (RFC-043 §4.2): a SAST
  key is the rule, the path and the flagged code, so a line shift keeps the
  decision and a material change to the code is a new finding that is judged
  again. The job's claims (`suppressed` flags, inline ignore comments) are
  never decisions; only the platform's are.

### Upgrade of existing connections to accept by default

Migration `ci_connections_upgrade` (the same model as
`step_up_creation_default_sensitive_off`) gives an existing connection the
defaults of a new one where no audited edit (`ci_trust_config.updated`,
before and after) ever changed the value: an all-projects connection accepts
every branch and new projects (`new_repositories: accept`, or `hold` when an
edit changed the old "Accept jobs of new projects before approval" and left
it off), and a GitLab connection that names its groups or projects accepts
every branch (its lists stay as typed). The protected-only value the server
forced when an edit switched a connection to every project is not a choice;
the value a named connection had before that switch is. GitHub connections
and connections already saved with `new_repositories` are not touched. The
migration reads the audit log once, writes no audit entry, runs in batches of
500 and its down changes nothing (the old values cannot be told apart from a
choice afterwards).

## Invariants

- A run never creates a sensor row and has no heartbeat; offline alerts never
  see it. Its pipeline is listed on the CI/CD page (never with the sensors)
  and is never offline and never dispatched.
- A pipeline is created only at a verified, admitted exchange, keyed by signed
  immutable ids; branch, job and tool labels never create rows.
- A repository asset is keyed by its code host and the host's immutable
  repository id (GitHub `repository_id`, GitLab `project_id`, Bitbucket
  repository UUID), not its name. The exchange finds it in order: the asset of
  an existing pipeline of that repository id; the asset whose repository
  extension carries the id on the same host (`asset_repositories.repo_id`,
  host from its web address; written by repository import from the code
  host's API and stamped by CI from the signed token); the asset named
  `host/path`; else a new one. A renamed or transferred repository therefore
  keeps its asset (findings, branches, baseline, gate policy, expectation,
  break-glass, owners) and the asset takes the new name when it is free.
  Repository import uses the same id first and names new assets `host/path`,
  so import and CI share one asset. Every lookup is tenant-scoped.
  Adding a repository (`POST /assets/repository`, the sync dialog) follows the
  same order (`pkg/domain/cirun/repository_match.go`): the id at the same
  host, the full path at the same host, a row without a host that has the
  full path when it is the only one, and last a row that is nothing but the
  short name when it is the only one. A server is its host and port: two
  code hosts on one machine are two servers, and an id counts only when their
  kinds do not differ. An SSH address says nothing about the port, so with one
  the path must match. New assets are named `host/path` without the port, as
  every report names them; when another stored repository has that host and
  path, the port tells them apart (`gitlab.example.com:8443/acme/shop`). A CI
  report may name its repository with or without the port and lands on the
  repository of its run. A request without an address finds the
  only repository of that path, but never moves its default branch: it does not
  say which server it means. Repository
  import and CI use the same lookup (`cirun.RepositoryKey`); CI does not take a
  row that names no server. A stored name that only leaves out the port of the
  server stays as it is. Azure Pipelines, CircleCI and Jenkins name the
  repository by its checkout address, often an internal port, and sign no id of
  the code host. Their pipeline keys and trust rules leave the port out, a
  pipeline stays on the asset it reports to, and a new one takes the only row
  with that path on the host whatever its port. With two such rows the port
  decides, and one that fits neither gets a new asset. Limit: two real servers
  on one host that have the same path share one asset for these jobs until
  both are stored. An equal short name or path end is
  never enough. Adding does not rename the stored asset and only fills in an
  empty id, path or address.
  A path that comes back with another id (a repository deleted and made again
  at the host) stays one asset: the stored id is kept and the asset's history
  says once for each new id that it changed (attribute `repository_id`).
  The id is bound to the host that vouches for it: CI takes the host from
  the verified issuer (a self-managed GitLab's own host, `github.com` only
  for GitHub's issuer), and import records an id only for a repository whose
  address is on the integration's own host (a self-hosted server listing
  `github.com` addresses imports them without an id or address, so it cannot
  claim a `github.com` repository). A rename is an `asset.renamed` audit
  event (old and new name, source `ci` or `repository_import`).
- Pipeline reads are tenant-scoped and follow the repository data scope.
- The run's branch, commit, pull request and pipeline URL come from the
  verified token; the report's own branch information is replaced.
- A pull or merge request run records its findings on its own scope:
  `pull/<n>` (GitHub, Azure Pipelines, Bitbucket, CircleCI, Jenkins) or
  `merge-requests/<n>` (GitLab), never on its head branch's name, which the
  author picks and may equal a real branch (a fork's `main`, `release/1.x`).
  A tag records on `tag:<name>` (`Run.ReportBranch`), compared with the
  default branch; it closes nothing and never writes the package list.
  A fork event records on `fork/pr-<n>`. A GitLab merge request pipeline
  (`pipeline_source` `merge_request_event`: detached, merged results or a
  merge train) whose token names only its source branch as `ref` records on
  `merge-requests/source/<branch>` and is never a default-branch run
  (`cirun.IsDefaultBranchRun`), whatever the source branch is called: it
  sets no baseline, closes nothing and never counts as exposure. Runs stored before this rule keep
  their rows; new uploads to such a run go to the pull request scope.
- A run's report changes only its repository asset; the baseline branch is
  decided server-side.
- A pull or merge request is compared with its base branch only when that
  base is verified and the branch may serve as a baseline; otherwise with the
  default branch. Verified: GitHub's signed `base_ref`; a GitLab merge
  request's target branch read from GitLab through the organization's GitLab
  connection (the token signs none); no other provider. A base branch the job
  reports (`base_ref` in the exchange) is ignored. A baseline branch is the
  default branch or a protected one; a name (`release/*`) never qualifies.
- A finding the run sees only on a non-counting branch is branch-only: left
  out of exposure views until a counting branch sees it
  (`branch-only-findings.md`).
- **Public repositories.** Everybody can read a public repository's pull
  requests, checks and job logs, so the comment, the check with its
  annotations, and the verdict its job gets give details only of problems the
  pull request adds (`cirun.publicVerdict`). Problems that were there before,
  every problem of a run that is no pull request, and every problem while the
  target branch was never scanned are one line per kind and a link; their
  number is given only while the verdict lists every finding. A secret the pull
  request adds is named by its kind and place; an exception's reason is left
  out. The verdict's `markdown` is built from that same copy. The upload result tells the job which results are decided, not how or
  by which rule (`cirun.JobUpload`). The decision, the kinds of reasons and the summary's counts do not change, so the
  job's exit code does not either. The visibility is the code host's answer
  when posting (GitHub: the pull request; GitLab: the project), else the
  signed claim (`repository_visibility`, `project_visibility`,
  `ci_runs.visibility`). Without either the repository is treated as public,
  and the text says that it is not known whether it is private;
  `internal` is not public. The tokens of Azure DevOps, Bitbucket, CircleCI
  and Jenkins never say it, and neither does a GitLab that does not sign
  `project_visibility`: their job logs always leave these details out. The
  console shows them.
- **Comments posted before a repository became public.** New comments are
  correct on GitHub and GitLab. On GitHub the older comments are rewritten.
  On GitLab, comments on merge requests posted before the project became
  public are usually not rewritten: check them, and edit or delete them by
  hand. The reason: we expect the token of a merge request pipeline to name
  the source branch, not the merge request, and then the run is stored
  without a merge request number (`ci_runs.pull_request` is empty) and the
  rewriting does not find it. A GitLab run whose token names the merge
  request is rewritten like a GitHub one. Rewriting (`RepostAsPublic`,
  `ci_runs.repost_until`) covers open pull requests whose newest posted run
  is at most 180 days old. It starts when a later run of the repository is
  posted, at most 20 comments per post, the newest first. The newest run that
  wrote or will write a comment decides, so an older verdict never replaces a
  newer one (`NewerCommentState`). What cannot be undone: a code host keeps
  the edit history of a comment and the annotations of an older check.
- Neither the CI provider's token nor the run token is logged, stored (only the
  run token's SHA-256) or audited. The trust preview stores nothing and
  records no token id.
- A trust configuration is read only for the tenant the exchange names, by
  its exact issuer, and a token is read with that configuration's provider
  mapping only.
- Coverage and a pipeline's gate count the default branch. When it has no scan
  or result, the lists say where there is one: `other_branch` (coverage) and
  `other_gate` (pipelines, a merge request's marked as such). A connection's
  default branch is a guess: `other_branch.default_branch` is set only when the
  code host, an administrator or a run named it.
  `other_branch.capabilities` is what that newest scan had, by its tools; the
  other capabilities stay "Never". Its time (`at`) has no limit, so the lists
  show how old it is. `failing_elsewhere` counts, over every page, the active
  pipelines whose `other_gate` is failing; `counts.failing` stays the default
  branch's.
- Coverage lists only repositories in the caller's data scope; marking a
  repository or retiring a pipeline out of scope is a 404. The alert job lists
  tenants once and every later query is tenant-scoped.
- Stale marking and retirement touch only open findings on the pipeline's
  repository that this pipeline alone reported and nothing saw after its last
  run; findings from people (pentest, manual, bug bounty, red team) are never
  touched. A new sighting reopens a not-observed finding.
- A run token is renewed only for the job it was issued to (same run id,
  attempt and job id).
- Audited: exchange (`ci_run.token_issued`/`token_refused`), each upload
  (`ci_run.results_uploaded`), the verdict (`ci_run.evaluated`) and each
  break-glass create, revoke and use. The actor is `ci:<provider>:<login>`.
- With "OIDC required for CI" (`tenants.ci_require_oidc`, default on for new
  organizations), a one-shot sensor's key is refused on every sensor route
  (`cirun.RunnerKeyPolicy`, wired into both sensor authenticators); the
  setting is read only for one-shot sensors, and an unreadable setting
  refuses.
- A run token (`octci_`) authenticates only `/ci/runs/{its id}/{results,
  results/{report_id},baseline-diff,evaluate}`: every session, API-key, console and MCP route
  refuses it, and the run routes refuse every other credential
  (`routes/ci_run_token_scope_db_test.go`). Another run's id answers 404.
- Refusals before a trust configuration admitted the token are uniform to the
  caller (`CI_TOKEN_NOT_TRUSTED`) and detailed in the audit log only after the
  token verified; refusals after admission tell the pipeline the reason
  (`CI_TOKEN_<reason>`, no other repository's or owner's data).

## Trust and scope

A trust with `manage_scope` adds the repositories it trusts to scope as repository entries (RFC-054 §17).

- **Code.**
  - `cirun.ScopePatterns` (`pkg/domain/cirun/scope.go`) derives the patterns.
  - `internal/app/cirun/scope.go` hands them to `scope.Service.SyncCITrust` (`internal/app/scope/ci_trust.go`).
    It does so on create, change and delete, as the person saving the trust (`Actor.ScopeWrite` and
    `Actor.ScopeApprove` come from their permissions).
  - `scope_target_ci_trusts` holds one link per pattern (`internal/infra/postgres/scope_ci_trust_link_repository.go`).
  - A pattern a wider pattern of the same trust covers has no link or entry of its own (outcome `covered`,
    `internal/app/scope/ci_trust_covered.go`; `scope.RepositoryCoverers` decides coverage). The sync walks wider
    patterns first and retires patterns the trust no longer claims last, so no repository leaves scope during a
    sync; `PlanCITrust` shares the same walk.
- **Runs.** A verified, tenant-bound exchange calls `CITrustSeen`, which records the evidence on the link. It may
  link an existing equal entry and never creates one.
- **API.** The trust API answers `manage_scope` and `scope_entries[]` (a covered pattern with `covered_by`), and
  the scope API answers `managed_by[]`.
  `manage_scope` needs `attack_surface:scope:write`.
- **Dry run.** `ci-trust-scope-plan` (in the API image, read-only) counts per tenant what turning it on would do
  for trusts saved before the option existed. Nothing turns it on automatically.

A token's `iss` (and the issuer's discovery document) may name the
configured issuer exactly or with one trailing slash (configurations are
stored without trailing slashes); host, scheme, path and any other spelling
must match exactly (`oidc.workloadIssuerMatches`). The discovery cache is
keyed on the configured issuer only, never on a token's spelling, so a
caller cycling `iss` variants neither grows it nor makes the platform fetch.
The `jwks_uri` must be on the issuer's host and port, where an absent port
is 443.
