# AI agents

Design: [RFC-132](../rfcs/RFC-132-ai-agent-principal.md). Code: `pkg/domain/aianalysis`,
`internal/app/aianalysis`, `internal/infra/postgres/aianalysis_repository.go`,
`internal/infra/http/handler/ai_analysis_handler.go`, migration `ai_agents`.

An **AI agent** takes part in triage like a person. It calls the same commands, with its own preset
and data scope, and its changes go through the same approvals, audit and notifications. The only
differences are the AI label and the provenance on everything it does.

## Flow: analyze a finding

Checked against the code of v0.19.1 and develop on 2026-11-05. On-demand
runs only; the built-in path is drawn below (an AI agent that runs on AI
workers takes the same checks, then queues an analysis job: "Runs on an AI
worker"). `POST
/api/v1/findings/{id}/ai/analyze` is the one caller of
`BuiltinExecutor.Analyze` (no console button, no event or schedule trigger
yet, though `aidom.Trigger` names them).

```mermaid
sequenceDiagram
  autonumber
  actor U as Member
  participant H as AIAnalysisHandler.AnalyzeFinding
  participant E as aianalysis.BuiltinExecutor
  participant S as aianalysis.Service
  participant B as aibundle, aimask, aimaskmap
  box Outside the platform
    participant M as LLM provider
  end
  participant F as Finding commands (as the AI agent)
  U->>H: POST /api/v1/findings/{id}/ai/analyze {kind, ai_agent_id}
  H->>H: module gate, AITriageRateLimiter,<br/>RequireAll(findings:read, ai_triage:trigger), data-scope guard
  H->>S: AssertViewer(tenant, viewer, finding)
  H->>E: Analyze(trigger on_demand, triggered_by viewer)
  E->>E: analyze.LookupKind (single-shot), TemplateFor,<br/>findings.GetByID(tenant, id)
  E->>S: Principal or DefaultAIAgent: consent, active,<br/>HealthReason (active owner, attestation), Effective permissions
  E->>S: Require(findings:read), AssertFinding (agent scope and an owner's)
  E->>S: StartRun: RunsPerHour (60), TokensMonth, deadline 30 min
  E->>E: settings EffectiveMode, own-provider policy, use case not off,<br/>ceiling = min(use case, agent), not tenant_only
  E->>B: BundleInput with a fresh 32-byte key, Build (aipolicy egress, mask),<br/>maps.Save(run key, snapshot), record fields sent and withheld
  E->>E: budget.Check(estimate), CreateProviderForTenant
  E->>M: Complete (JSON mode, 150 s or the connection's own time for an answer, 2,000 tokens)
  M-->>E: suggestions with evidence
  E->>E: ParseOutput, maps.Load, unmaskPayload, CheckEvidence,<br/>injection and unknown-placeholder flags
  loop each suggestion (actor.do)
    E->>F: Comment, SetStatus(confirmed), ChangeSeverity or<br/>RequestFalsePositive with WithExpectedRowVersion
  end
  E->>S: FinishRun (status, tokens, duration), even when canceled
  H-->>U: 200 run and actions (refused runs too, with their code)
```

`actor.do` decides per suggestion: a change needs no review reasons,
confidence at least 0.5, no conflict seen, and `UseCaseSetting.MayApply`
(auto_apply at its minimum confidence); otherwise it is a comment with the
hold reason. A severity raise is always a comment; a downgrade and a
likely false positive become requests a person decides, and stay comments
when a person triggered the run (`reasonTriggeredByUser`, RFC-132 D7). A
true-positive verdict confirms a `new` finding with `findings:status`. A
row-version change since the agent read the finding turns the change into a
comment (`finding_changed`).

**Quote check.** A quote in the evidence must be in the field it names, word for
word, in the masked value the model was given (`aibundle.Bundle.FindQuote`). One
that is not holds the change as a comment (`quote_not_found`). A reference
without a quote is still accepted. The result of an AI worker is checked for its
references only: the platform does not keep the bundle it sent.

## Identity

- An AI agent is a **service account** (`users.kind = 'service'`) plus one row in `ai_agents`.
  The service-account triggers apply unchanged: one organization only, never owner or administrator,
  never full data access, never a sign-in identity (no password, no MFA, no session).
- It is **not a seat**: the seat count skips service accounts that have an `ai_agents` row
  (`LimitsRepository.Usage`).
- It is **never an approver**: the approver directory lists people only
  (`ScopeActorRepository.FindingApprovers`), and an AI agent never holds an approve permission
  (deny list below).
- It has a **role** (`ai_agents.role`: `analyst` by default, `remediator`, `reporter`, `hunter`, `router`) that
  says what it is for. The role grants nothing; the preset below sets what it may do. Only the analyst role
  has a built-in executor today.
- It has **no credential and no database role of its own**: triggers refuse an API key, an MCP grant or a
  `user_roles` row for an AI agent, and a service account that has any of those cannot become one.
  The service-account screens refuse to mint its keys or delete it. It acts only through the
  platform's executor, which resolves it at every run (owners, attestation, preset, deny list).
- Several AI agents per organization are allowed, for example one per team with that team's asset
  scope.

## What an AI agent may do

Effective permissions are computed at every run start (`Service.Principal`), fail closed:

```
effective = preset permissions
            ∩ what the person who asked holds; for a run nobody asked for,
              the union of what the accountable people hold (an owner or administrator holds everything)
            − deny list
```

- **Preset** (in code, `aianalysis.Preset.Permissions`; no editable role, so nobody widens an AI agent
  by editing a role). The person who sets a preset must hold its permissions:
  - `suggest`: read, comment, open approval requests.
  - `triage`: also status, triage (duplicates), severity, assignment.
- **Deny list** (`aianalysis.Denied`): every `*:approve`, `*:delete`, `*:export` and `*:reveal`,
  `findings:verify`, `findings:fix_apply`, `findings:bulk_update`, lifecycle and retest-check
  writes, and everything under `settings:`, `team:`, `integrations:`, `audit:`, `sensors:`,
  `service_accounts:`, `findings:suppressions:` and `scans:` (except `scans:read`).
- **Ceiling**: setting a preset or changing owners is refused when the preset carries a
  permission no accountable person holds (the error names it). At run start the AI agent gets
  the intersection, so it loses a permission the moment its owners do.
- **Data scope**: the AI agent's own team memberships. A subject must also be visible to the person
  who asked, pentest campaign included, or, when nobody asked, to at least one accountable person
  (`Principal.AssertFinding`); out of scope reads as not found.

### A run a person asked for

The AI agent does what both it and the person may do, whichever is less. The accountable people keep
answering for the agent (without one it pauses), but their rights add nothing to the run.

- **Asking** needs `findings:read`, `findings:comment` and `ai_triage:trigger`, because the result is
  written on the finding. Without them: 403, nothing is sent, no run is recorded, and the agent is not paused.
  Only a signed-in person asks: an API key is read-only and an MCP token works on the MCP endpoint only.
- **Before the answer is applied** the person and the agent are resolved again
  (`BuiltinExecutor.principalNow`), for a built-in run after the model answered, for a worker's when its
  result is taken. The person must still be an active member with those rights and the finding in their
  scope; otherwise the run ends refused `requester_not_allowed` and nothing is written. The tokens stay counted.
  When those rights cannot be read, nothing is written either and the reason is `rights_not_checked`.
- A run on demand whose person's account is gone is refused the same way. It never goes on with the
  accountable people's rights.
- A schedule or an event is a run nobody asked for.

Risk-lowering changes always become requests. When the requester is an AI agent, the finding service
evaluates the request at the strictest false-positive and acceptance level and treats the requester
as unable to approve, whatever the organization's settings (`VulnerabilityService.isAIAgent` in
`finding/approval_policy.go`), so a person always decides.

## Read-only assistance

Help that changes nothing (explain a finding, summarize a timeline, translate, answer a question) runs
under the viewer's own permissions and has no AI agent principal. It runs in an assistance context
(`aianalysis.WithAssist`), set only in process (no token or header sets it). In that context:

- every finding write path refuses with `ErrAssistReadOnly` (`aianalysis.RefuseAssist`: finding
  create and update, status batches, severity decisions, comments, approval and severity requests,
  retest requests, timeline rows);
- `postgres.DB` refuses `ExecContext`, a non-read-only `BeginTx` and any writing statement through
  `QueryContext`/`QueryRowContext`;
- `Service.Principal` and `Service.StartRun` refuse, so assistance can never act as an AI agent.

A comment drafted with AI is posted by the viewer, as themselves, outside the assistance context.
Every change to state is made by an AI agent.

## Accountable owners

`ai_agent_owners` holds people and teams (at least one). The **accountable people** are the person
owners who are active members and the active person members of active owner teams, with membership
end dates honoured (`AgentRepository.PeopleOf`).

| Event | Effect |
|---|---|
| No accountable person left (offboarding, suspension, team emptied or deactivated) | the AI agent pauses with `no_active_owner` at the next run start and at the hourly sweep (`AIAgentSweepController`) |
| Attestation older than 90 days (`attest_due_at`) | pauses with `attestation_expired`; an owner (or an administrator) attests to resume |
| Nothing effective left | pauses with `no_permissions` |
| Owners replaced | needs `service_accounts:manage` and re-verification when the organization requires it; the preset must fit the new owners; a `no_active_owner` pause lifts |

Owners may pause their AI agent. `service_accounts:manage` disables it (kill switch) and, with a recent
sign-in, resumes, deletes or changes it. Every change is a critical or high audit row
(`ai_agent.*`).

## Provenance

The executor puts an `aianalysis.Provenance` in the context before it calls any command: AI agent,
run, executor, provider, model, prompt template id and digest, the accountable owners at that moment,
who triggered the run, and the evidence references the suggestion behind the change cited (`evidence`,
as checked by the platform). A run on an AI worker adds the worker (`sensor_id`), the model family it
reported (`model_family`) and the sha256 of its result (`result_digest`). The time is the row's own
timestamp; the run id links the row to the run, its bundle and its citations. A person's later
decision on anything the AI agent filed (approving its request, confirming its suggestion) is that
person's own row, never merged into the AI agent's.

- The finding activity writer stamps `source = 'ai_agent'` and `source_metadata.ai` on rows the
  AI agent writes; a database trigger labels **every** row whose actor is an AI agent
  `actor_type = 'ai'`, whatever code path wrote it.
- The audit logger stamps `metadata.ai` and `auth_method = 'ai_agent'`.
- Rows whose actor is someone else in the same context are not stamped.
- An expression index on `source_metadata->'ai'->>'run_id'` serves per-run queries (undo, metrics).

## Runs

`ai_runs` is the ledger: one row per run with the AI agent, the accountable snapshot, the trigger and
who triggered it, model and prompt, bundle digest, fields sent and withheld, usage and cost. Status is
the run's logical state: `queued`, `running`, `waiting_tool`, `waiting_approval`, then `completed`,
`failed`, `canceled` or `refused`.

- One live run per subject and use case (partial unique index). A live run past its deadline
  (`RunDeadline`) gives the slot up when the next run starts (failed with `timeout`). Work somebody gave
  to an AI agent they connected ([spec](../specs/agent-work.md)) is a row here too: a run answers
  `AI_AGENT_ON_IT` (409) while that agent is on the finding, and takes over when it has been silent for
  an hour. That work is not read or listed as a run; the finding shows it under its agents.
- A built-in run is not bound to the request that started it. `POST .../ai/analyze` may stay open for
  up to 22 minutes (`MaxRunTime`; other requests keep `SERVER_REQUEST_TIMEOUT`), and when the caller
  leaves, the run goes on: the answer is used, its tokens are counted and the run is recorded. A proxy
  in front of the platform can close the request sooner; the finding's runs then show the result.
- A finished run records its `outcome` (`applied`: it changed the finding; `proposed`: a request or a
  held change waits for a person; `no_change`: it only added information; `abstained`), and an
  `action_log` of each suggestion with what became of it and why (codes only, never text). A run also
  keeps `subject_row_version`, the finding's row version when it built its bundle.
- Budgets per AI agent: runs per hour, tokens per month (inside the organization's AI token budget).
- A run is readable only by someone who can see its subject (finding subjects only for now).
- The per-run index on `finding_activities` is built concurrently by its own migration.

## The built-in executor

`BuiltinExecutor.Analyze` (`internal/app/aianalysis/builtin.go`) runs one single-shot kind as an AI agent:

1. reads the finding (another organization's id is not found and records nothing), resolves the
   principal (`Principal` or, without an agent id, the first active AI agent that may read the
   finding), and checks `findings:read` and the AI agent's scope;
2. starts a run (budgets, one live run per subject and use case);
3. builds the masked bundle under the AI agent's data class ceiling, calls the model, validates the
   output against the kind's schema and maps placeholders back through the stored mapping;
4. turns each item into the AI agent's own command (`finding.AIAgentCommands`), with the provenance
   in the context, within the organization's setting of the run's use case
   ([AI use cases](ai-use-cases.md)): `off` refuses the run (`use_case_off`) before any model call,
   `suggest` (the default) writes every item as a comment, and the data class sent is the lower of
   the use case's ceiling and the AI agent's. What may stop the run is read again after the model
   answered (`readyToApply`, the same for a worker's result): the organization's AI switch
   (`not_configured`), the use case (`use_case_off`), the AI agent (paused, disabled or deleted:
   `ai_agent_unavailable`) and the person who asked. If one of them cannot be read, the run fails
   (`internal_error`, `rights_not_checked` for the person). Either way nothing is written and the
   tokens stay counted. When the model is asked a second time before a request that lowers a
   finding ([spec](../specs/ai-lowering-second-question.md)), all of this is read once more after
   that answer; a stop then ends the run before the request and before every later item. In `auto_apply`, at or above the use case's minimum
   confidence:

| Output | Command | Needs | Result |
|---|---|---|---|
| summary, remediation steps, needs-info | internal comment | `findings:comment` | comment |
| true positive on a new finding | status `confirmed` | `findings:status` | applied, else a comment |
| severity | severity change | `findings:severity` | downgrade a severity request; a raise stays a comment (a severity never changes without a person) |
| likely false positive | false-positive approval request | `findings:write` | request a person decides |

Output that cites nothing real, carries a placeholder the run did not issue, comes from a bundle with
injection markers or has a confidence under 0.5 is written as a comment only. Before each change the
finding is read again: if someone else changed it since the AI agent last saw it, the change is
written as a comment instead, and every command carries the expected row version. AI agent comments
are internal (never sent to tickets or integrations).

## Runs on an AI worker

An AI agent runs **built in** (the default: the platform calls the model) or **on the
organization's AI workers** (`executor = tenant_worker`): sensors on the `ai-worker` grant profile
([sensor-pairing.md](sensor-pairing.md), "The AI worker profile") that hold their own model keys.
`PUT /api/v1/ai/agents/{id}/executor` with `{"executor":"builtin"|"tenant_worker"}` sets it
(`service_accounts:manage` and re-verification when the organization requires it; audited `ai_agent.executor_changed` with the
executor before and after). `platform_worker` and `external` are refused (400).

`BuiltinExecutor.Analyze` resolves the principal and checks `findings:read` and the data scope as
for a built-in run, then hands a worker agent to `WorkerExecutor`
(`internal/app/aianalysis/worker.go`):

1. `StartRun` records the run as `queued` (no sensor yet), executor `tenant_worker`, deadline the job
   deadline plus one minute.
2. `prepare` runs the same steps as a built-in run (AI off for the organization refuses with
   `not_configured`, use case off, data class ceiling, masked bundle with the mapping saved on the
   platform, fields sent and withheld, budget pre-check). `tenant_only` data is allowed here, since it
   stays on a worker the organization runs. The bundle is fitted to the job's size limit by its
   **encoded** size (`aibundle.Bundle.Fit`): knowledge excerpts go first, then the longest field
   values are shortened (ending in `[shortened by the platform]`) or withheld; every change is stated
   in the bundle text and the shortened fields are in the audit row. A job is never sent over the
   limit (`bundle_too_large` when even the smallest bundle does not fit).
3. The job is an `openctem.analyze/v1` document validated by `analyze.MarshalJob`: `job_id` = the run
   id, the subject, the masked `bundle.text`, the prompt template id and digest, `budgets` (tokens:
   40,000 or what is left of the AI agent's monthly tokens; seconds: 900), `model_policy` (the
   provider and model the organization chose for its own key, nothing otherwise; never the key) and
   `deadline` (now + 15 minutes). The command payload is `{"job": <the job>,
   "required_capabilities": ["analyze.<kind>"]}`: the job schema is closed, so the routing key sits
   next to it.
4. The run is updated with what it sends (including `injection_suspected`, so a result applied later
   is held to the same comment-only rule), bound to the command id (`ai_runs.command_id`), and the
   `analyze` command is created with that id, priority `high` when a person asked, expiring at the
   job deadline. Audit `ai_agent.analysis_job_queued` names the run, job, finding, kind, data class,
   fields and bundle digest, never the text. The answer is `202` with the queued run.

Only the platform creates `analyze` commands: the commands API does not accept the type. The claim
hands one only to a sensor of the same organization whose grant is an explicit AI worker grant (job
types exactly `[analyze]`, `Grant.ServesAnalysis`) and that advertises `analyze.<kind>`; a legacy-broad
grant, a scanning profile, a poll without a sensor identity or a claim that reads no grant gets
nothing (fail closed). Shared sensors never see one (it is not a shared job). Signing at claim is the
same as for every command type.

The job's payload carries the finding's text and its result the worker's answer, so the commands a
member reads (`GET /api/v1/commands`, `commands:read`) follow the same rule as the run routes: a
command about a finding (an `analyze` job, found through its run's `command_id`; a retest's check or
reach command; a `validate` job) is listed **without its payload and result** unless the caller holds
`findings:read` and the finding is in their data scope and pentest campaigns, and its logs
(`GET /api/v1/commands/{id}/logs`) answer 404. An `analyze` job whose run cannot be found, or whose subject is not a finding, is shown to
nobody (fail closed). A command about a pentest finding the caller may not see (not on its campaign's
team, or a client before it is published) is not listed and not counted. Commands about no finding are
unchanged.

**Every worker run ends.** `Service.EndStaleWorkerRuns`, run every minute by the `ai-worker-run-sweep`
controller (index `idx_ai_runs_worker_live`; a job of the core `findings` module, so it runs whether `ai_triage` is on or off), ends live worker runs that can no longer get a result:

| Cause | Run |
|---|---|
| past its deadline | `failed`, `deadline_exceeded`; its job, if still open, is canceled |
| its job expired (command expiry) | `failed`, `deadline_exceeded` |
| its job failed | `failed`, `worker_error` |
| its job was canceled | `canceled`, `job_canceled` |
| its job is gone | `failed`, `worker_unavailable` |

A worker run moves past `queued` only together with its sensor (`chk_ai_runs_worker`). Before it
ends runs for lack of a result, the sweep takes any result that arrived but was not taken yet (below).

## Applying a worker's result

A worker completes its analysis job with an `openctem.analyze.result/v1` document as the job's output
(`{"result": {"output": <result>}}`; `metadata.output` is read for an older worker). The platform
trusts the request, not the document, and then the document only as untrusted data.

**Who may end the job.** `complete` and `fail` of an `analyze` command are accepted only from a
request signed with the worker's own registered key (RFC 9421, the body covered by its content
digest; `sensorsig`) that states the lease epoch it holds the job under
(`X-OpenCTEM-Lease-Epoch`). A bearer key, an unsigned request, a request without the epoch or under a
superseded epoch, and a sensor of another organization are all told `command-not-found`
(`command.Transition`, `signedOnly`). Only the platform creates the
job, and only an AI worker grant claims it.

**Taking the result** (`WorkerExecutor.ApplyResult`, `internal/app/aianalysis/worker_result.go`), right
after the real completion (never on a replay) with the command's own organization, and by the sweep
for a completed job whose request ended first:

1. The run is found from the platform's own job payload (`job_id`), never from the worker's document,
   and must be the same organization's run bound to this job (`command_id`).
2. One statement claims it (`ClaimWorkerResult`): only while it is `queued` or `running`, within its
   deadline and without a result; it sets the run `running` on the completing worker with the sha256
   of the result. A replay, a second caller or a result after the deadline takes nothing.
3. The document must satisfy the result schema (at most 256 KiB) and name the run's job; otherwise
   the run fails `invalid_output` or is refused `job_mismatch`. Usage is recorded (provider, model,
   model family, tokens, template; names cleaned and bounded) and the tokens are charged to the
   organization's AI budget.
4. A `refused` or `failed` result ends the run with the worker's error code when it is on the allow
   list (`unsupported_kind`, `policy_restricted`, `bundle_too_large`, `model_refused`,
   `budget_exhausted`, `invalid_output`, `provider_error`, `deadline_exceeded`,
   `not_assessable_<reason>`), `worker_error` otherwise. Nothing is applied.
5. The organization's AI settings and use case are read again (AI off: `not_configured`; use case off:
   `use_case_off`; not readable: `internal_error`), and the AI agent is resolved again (paused, disabled or
   deleted since, no permission left, or the finding no longer in its scope: refused
   `ai_agent_unavailable`), and the person who asked (`requester_not_allowed`, `rights_not_checked`).
6. The suggestions go through the same `apply` as a built-in run's output: the kind's output schema,
   one suggestion per kind, unmasking through the platform's mapping, the evidence check (bundle
   fields and the knowledge excerpts the run carried), and the governance below. The finding is
   compared with the row version **the run saw when it built the bundle**: if anyone changed it since,
   every change becomes a comment (`finding_changed`). A person's action always wins.
7. An `incomplete` result applies what validates; the run completes with the worker's code.
   The outcome is written only over the claim (`FinishClaimedRun`: still `running` with this result
   digest), so a run the deadline sweep ended meanwhile keeps the sweep's outcome.
8. Audit: `ai_agent.analysis_result_applied` or `ai_agent.analysis_result_refused` with the run, job,
   finding, worker, provider, model, model family, result digest, status, outcome, error code and the
   action log (never model text).

**Untrusted text.** Whatever the model or the worker wrote is stored as plain text: every character
markdown or HTML gives a meaning is escaped, and bare addresses are broken, so nothing in an AI
comment or request renders as a link, an image or markup (no address is fetched when the comment is
shown). Payload text is bounded (`aidom.NormalizePayload`). A suggestion whose own text matches a
prompt-injection pattern is written as a comment only (`output_injection_suspected`), as is every
suggestion of a run whose bundle was flagged when it was built (`injection_suspected`, stored on the
run).

**What can happen without a person.** For both executors:

| Suggestion | Becomes |
|---|---|
| summary, remediation steps, needs-info | a comment by the AI agent |
| `true_positive` on a `new` finding | the move to `confirmed` when the use case is on auto-apply at or above its minimum confidence **and** the organization's switch and limits allow it ([ai-autonomy.md](ai-autonomy.md)); a comment otherwise |
| a severity raise | a comment (a person decides) |
| a severity downgrade | a severity request a person decides (never from a run a person started). It must quote the code location or the platform's own answer "not reachable", whole. For a known exploited or reachable finding the request begins with that reason |
| `likely_false_positive` | a false-positive request a person decides (never from a run a person started) |

Lowering risk (false positive, a lower severity, duplicate, risk acceptance, closing) is never
automatic: the AI agent can never approve, and its requests follow the organization's approval
levels.

## API

| Route | Gate |
|---|---|
| `GET /api/v1/ai/agents`, `GET /api/v1/ai/agents/{id}` | `ai_triage:read` |
| `POST /api/v1/ai/agents`, `DELETE /{id}`, `PUT /{id}/owners`, `PUT /{id}/preset`, `PUT /{id}/executor`, `POST /{id}/reactivate` | `service_accounts:manage` + re-verification when the organization requires it |
| `POST /api/v1/ai/agents/{id}/disable` | `service_accounts:manage` |
| `POST /api/v1/ai/agents/{id}/suspend` | `ai_triage:read`; an accountable person or `service_accounts:manage` |
| `POST /api/v1/ai/agents/{id}/attest` | `ai_triage:read` + re-verification when the organization requires it; an accountable person or an administrator |
| `GET /api/v1/ai/runs/{id}` | `findings:read` + `ai_triage:read`; not for work given to a connected agent (404); the subject in the caller's scope and, for a pentest finding, on the team of its campaign (not its client) |
| `GET /api/v1/findings/{id}/ai/runs` | `findings:read`, the same checks. Without `ai_triage:read` what was sent and what it cost is left out. Each run names its AI agent (`ai_agent_name`); the finding's runs are also a part of the finding page view |
| `POST /api/v1/findings/{id}/ai/analyze` | `findings:read` + `ai_triage:trigger`, rate-limited; the finding in the caller's scope; the AI agent acts within its own principal |

## Tests

`internal/infra/http/routes/ai_agent_db_test.go` (real Postgres): no API key, MCP grant, role,
identity or password for an AI agent; risk-lowering waits for a person with the organization's
approval levels off; service account within its preset,
ceiling at create and at run start, never an approver, cross-tenant refusals, own plus owner data
scope, pause when the owner leaves and when a team empties (sweep), attestation expiry, kill switch,
one live run under a race of eight workers, activity label and provenance, not a seat.
`internal/infra/http/routes/ai_executor_db_test.go`: a suggest AI agent comments and opens a pending
false-positive request but changes nothing; a triage AI agent confirms and raises severity, and a
downgrade becomes a request; unsafe output only comments; scope, cross-tenant and owner-left refusals
record no run; a concurrent change is never overwritten. `internal/app/retest/ai_agent_scope_db_test.go`:
an AI agent's retest of an out-of-scope target is refused before any job exists.
`internal/infra/http/routes/ai_worker_executor_db_test.go`: a worker agent queues exactly one
schema-valid `analyze` job with the masked text only (no host, address or secret), bound to a queued
run, audited without the text; scope, cross-tenant, AI off and kill switch queue nothing; an oversize
bundle is fitted under the document limit; overdue, expired and failed jobs end their runs and a new
run can start. `ai_apply_checks_db_test.go`: a pause, disable or delete of the AI agent, AI off or the use case off
while the model or a worker is busy leaves the finding as it was, with the tokens counted; the same when a
switch cannot be read. `ai_worker_result_db_test.go`: a result is applied once as the AI agent with the
worker, model family, result digest and cited evidence on every row it writes and an audit row, a
downgrade and a false positive stay requests, a person's change in between turns the change into a
comment; a replay, another job's result, another organization, a stale epoch, a bearer or unsigned
request, an invalid document, a late result, a disabled AI agent, a paused organization and a reached
limit apply nothing; worker markup is stored escaped and injected text only comments; the sweep takes
a result its request left untaken. `sensor_analyze_claim_db_test.go`: a legacy-broad sensor advertising the kind, a
scanner, another organization and a claim without a grant read get no analysis job; only a request signed by the worker's key under its lease epoch ends one.
`TestAIAssist_CannotWrite_DB`: in an assistance context comment, status, severity and approval
request are refused and nothing is written; no principal is resolved.
`pkg/domain/aianalysis/ai_agent_test.go`: deny list, ceiling, presets, health, provenance stamping,
AI agent requests always need a person.
