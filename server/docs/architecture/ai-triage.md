# AI triage

The console calls this the **AI check** (vi: "AI kiểm tra"). Code, API paths,
permission keys, the module id and audit event names keep `ai_triage`.

AI triage asks a language model for an advisory reading of one finding:
severity assessment, exploitability, business impact, false-positive
likelihood and remediation steps. The result is a suggestion for a person;
it never changes the finding on its own.

Status: shipped. Planned work is listed at the end. Design and decisions:
[RFC-119](../rfcs/RFC-119-ai-triage-governance.md).

> The sub-modules `ai_triage.bulk`, `.auto`, `.workflow`, `.byok`, `.agent` and
> `.custom_prompts` were removed (migration 20261028153739). The feature is gated by
> the `ai_triage` module and the `ai_triage:*` permissions only. Model output is
> a suggestion stored on the triage result; the service never writes a
> finding's severity or priority (guarded by `no_human_free_change_test.go`).

## Who turns it on

- **Platform administrator**: sets up the platform AI provider in the
  console (System > AI provider: provider, model, write-only key; for a
  self-hosted or gateway model, the `openai_compatible` provider with a base
  URL and an optional key), or with
  an environment key (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
  `GEMINI_API_KEY`), which pins the provider. A key makes platform AI
  available; nothing is sent until an organization turns AI triage on.
- **Organization administrator** (owner or administrator): turns AI triage
  on or off for the organization in Settings > AI
  (`GET/PUT /api/v1/organization/settings/ai`, `settings:write`, a recent
  sign-in, audited as critical `ai_settings.updated`). Turning it on is the
  organization's consent to send finding content, within its AI data policy,
  to the provider. It is stored in `tenant_ai_settings` (`enabled_at`,
  `enabled_by`); until then the effective mode is `disabled`. The worker checks consent
  again, so turning it off stops jobs already queued (`ai_disabled`).
- **Upgrade**: migration 003140 keeps AI triage on for organizations that
  already had a triage result (`enabled_by = upgrade`, one audit row
  `ai_settings.opt_in_migrated` each); every other organization starts off.
- **Members**: the AI triage button (`ai_triage:trigger` and
  `findings:write`); bulk also needs `findings:bulk_update`. Everybody, owners and
  administrators too, must also stand on the
  [list of who can use AI](authorization-matrix.md#who-can-use-ai).

`GET /api/v1/findings/ai-triage/config` tells the web UI whether the button
works (`is_enabled`) and, when not, why: `not_enabled` (an organization
administrator turns it on in Settings > AI), `platform_not_configured` (a
platform administrator sets up a provider in the console),
`budget_exhausted` (the platform's monthly tokens are used up) or
`own_limit_reached` (the organization's own stop for its own key is used up). `platform_configured` says whether the platform has an AI
provider, also while the organization has not opted in, so that Settings > AI
can name every reason the button is missing. It also returns the month's token use and limit of whoever pays:
`monthly_token_limit` and `tokens_used_this_month` are the platform's figures,
or, with `token_payer: "organization"`, the organization's own (limit 0: none).

## Web UI

- **Settings > AI** (`web/src/app/(dashboard)/settings/ai`, Security group,
  module `ai_triage`): a status strip (AI triage on or off, source, this
  month's use against the limit, automatic triage, masked data kinds; each tile
  opens its tab) and six tabs in the URL (`?tab=`). Provider: the on/off switch
  with a consent dialog, what is sent (folded), the pentest data policy, the
  source (Platform AI, Own provider, Off) with the own provider's form
  (write-only key, Test connection). Use cases: the per-use-case mode and
  data class ceiling ([AI use cases](ai-use-cases.md)). Features: automatic triage, AI agents.
  Knowledge (with `ai_knowledge:read`). Limits and data: the month's token use
  against the limit, a link to the TLP policy, data masking. Activity (with
  `audit:read` and the audit module): the latest AI events from the audit log.
  Read-only for anyone who may not change it; a notice when no provider is set up.
- **AI triage button** (finding header): hidden when the module is off. When
  AI cannot run, it stays visible but disabled-looking and opens a short
  explanation instead: off for the organization (owners and administrators
  get a link to Settings > AI, members are told to ask one), no provider on
  the installation (a platform administrator sets it up in the console), or
  the monthly allowance used up. A refused request (for example
  `AI_POLICY_RESTRICTED`) and a failed triage show a translated message for
  their code; one toast per run. After a failure it reads "Retry AI check"
  and always asks the model.
- The Overview tab and the AI card of triage mode keep the last completed answer while a newer
  run waits, runs or has failed (`last_answer` in `GET /findings/{id}/ai-triage`).
  A failed run is one line above it: when, why, and "Try again"
  ([spec](../specs/ai-triage-failed-try.md)).
- The Overview tab shows the false-positive likelihood (older activity rows,
  which stored the model's confidence that the finding is real, are shown as
  the inverse band).

## Cost controls

- Monthly budget per organization for platform AI (`ai_triage_budgets`), on
  by default: 2,000,000 tokens per month (`AI_TRIAGE_BUDGET_ENABLED`,
  `AI_TRIAGE_BUDGET_DEFAULT_TOKENS`, set on the month's row when it is
  created). A triage that would pass it fails with `budget_exhausted`. When
  the counter cannot be read, work nobody waits for is refused, also when a rule
  started it in a person's name
  (`budget_unavailable`; a queued triage is tried again) and a person's request
  goes on, unless `AI_TRIAGE_BUDGET_STRICT` is on. The
  cap counts only calls the platform pays for. A platform administrator sets it for one organization in the
  console (Organizations, the organization, Limits;
  `/api/v1/admin/tenants/{tenantId}/ai-budget`, table `ai_budget_limits`); it
  holds from the next request to the AI and in the months after. Without it the
  installation's default applies.
- **An organization's own key or own AI worker** (the payer is the
  organization): the platform's monthly limit does not apply. Its tokens are
  counted apart (`ai_triage_budgets.own_tokens_used`) and do not raise the
  platform's figure. The organization may set its own monthly stop
  (`tenant_ai_settings.own_monthly_tokens`, 0 = none, the default) in
  Settings > AI > Limits, with the same right as the other AI settings; a change
  is audited (`own_monthly_tokens`). At the stop, calls are refused with
  `own_limit_reached` (the assistant: `ASSISTANT_OWN_LIMIT_USED`), and nothing
  switches to the platform key. The payer is taken from the same settings the
  provider connection of a call is built from, so a change of source during a
  run does not move its tokens. In the console the organization's budget answers
  `own_provider: true`: the number does not apply.
- Provider rate limit: `AI_RATE_LIMIT_RPM` per provider key, and each
  organization's own bucket in front of the platform key's
  (`AI_RATE_LIMIT_TENANT_RPM`, default 20), so one organization cannot starve
  the others.
- Requests that may wait: 100 per person and 1,000 per organization (see The
  queue); past that a request is refused with the numbers (429).
  A request the provider fails on (a server error, or overload) waits and is tried again
  behind the others. When it fails on the same finding again and again while it answers
  others, the request ends with that reason.

## Flow

Checked against the code of v0.19.1 and develop on 2026-11-05 (no change
between them in this area).

Entry points: `POST /api/v1/findings/{id}/ai-triage` (the button;
`ai_triage:trigger` + `findings:write`), the workflow action
`trigger_ai_triage`, auto-triage of new findings (organization setting) and
`POST /api/v1/findings/ai-triage` for up to 100 findings (also
`findings:bulk_update`; the older `/ai-triage/bulk` is deprecated, sunset
2027-01-15). Every route under `/api/v1/findings/{id}` passes the
data-scope guard (`middleware/data_scope_guard.go`: `AssertFinding` and
`AssertFindingCampaign`), so an out-of-scope finding is 404 before the
handler.

```mermaid
sequenceDiagram
  autonumber
  actor U as Member, workflow or auto-triage
  participant H as AITriageHandler
  participant S as aitriage.AITriageService
  participant DB as ai_triage_results
  participant W as QueueWorker (one per replica)
  box Outside the platform
    participant M as LLM provider (pkg/httpsec client)
  end
  U->>H: POST /api/v1/findings/{id}/ai-triage
  H->>H: module gate ai_triage,<br/>RequireAll(findings:write, ai_triage:trigger), data-scope guard
  H->>S: RequestTriage
  S->>S: loadAISettings: EffectiveMode not disabled, ownProviderBlocked,<br/>platformReady, requireTriageOn (use case not off)
  S->>S: findingRepo.GetByID(tenant, id), checkEgress (aipolicy),<br/>refuseUnrequested (bug bounty needs a person)
  S->>DB: nothing changed since the last result: 200 with it, end
  S->>DB: join the finding's live run, or add a waiting row (429 past the limits)
  S-->>H: 202 run id, place in line, WebSocket ai.changed, activity, audit
  W->>W: llm.Reserve: a place at the model, else nothing is claimed
  W->>DB: Claim: the run whose turn it is, FOR UPDATE SKIP LOCKED
  W->>W: rights of everybody who asked; nobody left: requester_gone
  W->>W: settings and use case again, ceiling, GetByID, checkEgress,<br/>refuseUnrequested, CreateProviderForTenant
  W->>W: buildTriagePromptSafe: fields under the ceiling, nonce fence,<br/>masked under the organization's policy (aimask)
  W->>W: BudgetService.Check (estimate)
  W->>M: provider.Complete (JSON mode)
  alt transient failure with retries left
    W->>DB: PutBack: waits again, later
  else other failure
    W->>DB: failTriage with a fixed code
  end
  W->>W: unmask the answer (unknown placeholder: needs review), ValidateAndSanitize, applyInjectionGuard, BudgetService.Record
  W->>DB: MarkCompleted (a save failure is final)
  W->>W: needs_review audit, activity, proposeFalsePositive (auto_apply only),<br/>audit completed, workflow event (not for bug bounty), WebSocket
```

Key files: `internal/app/aitriage/service.go` (request, worker, auto-triage),
`internal/app/aitriage/errors.go` (failure codes), `internal/app/aipolicy`
(AI data-egress policy), `queue_requests.go` and `queue_worker.go` next to it
(asking, running), `internal/infra/postgres/ai_work_queue_repository.go` (the
queue), `internal/infra/llm` (providers, places, rate limit),
`internal/infra/http/handler/ai_triage_handler.go`.

## AI data-egress policy

One policy decides whether finding content may leave the platform for a
model, for both AI paths: the organization's own AI application over MCP and
the platform's AI triage (`internal/app/aipolicy`).

- A finding that is not a pentest finding passes.
- A pentest finding passes only when its campaign's TLP is at or below the
  organization's TLP limit for AI (Settings > AI applications, default
  amber) and the campaign lead has not turned AI assistants off.
- A pentest finding without a campaign, or whose campaign cannot be found,
  is refused. A policy or campaign read error refuses (fail closed). Without
  the policy wired, every pentest finding is refused.

AI triage checks the policy at request time (the button, the workflow
action, bulk and auto-triage) and again in the worker right before the call,
so a campaign whose TLP was raised after the request is still kept back. A
refused request answers `403 AI_POLICY_RESTRICTED`; a refused queued job
fails with `ai_policy_restricted`; auto-triage simply does not queue it.

AI triage is masked like an AI agent's run
([AI context masking](ai-context-masking.md)). For each request the worker
makes a masker with a fresh random key under the organization's masking
policy (Settings > AI > Data masking), with the organization's and the
asset's names seeded (`MaskingInputs`, the same `BundleInput` an AI agent's
run uses; unwired, every class is masked). `buildTriagePromptSafe` masks the
title, description and file path with the policy, and the code snippet
(restricted) with every class; source, tool, CVE, CWE, OWASP and compliance
ids go as written. Secrets always become `SECRET_n`, a leaked secret's
description is also passed through `safetext.RedactSecrets`, and its snippet
is never sent. The prompt carries the trusted placeholder facts (which masked
address is in which masked network, a secret's type and length).

The model's JSON answer is unmasked string by string before validation, so
the stored result, its raw response, workflows and audit see real values.
A placeholder the request never issued stays as text and adds a validation
warning (the result needs review and never becomes a false-positive
proposal). The map exists only in memory for that request: it is never
stored, logged or sent; the log preview of an invalid answer shows the masked
text. A failed policy or name lookup sends nothing (the queue retries).
A class the organization leaves readable is sent as written, as for AI
agents.

## What an AI reviewer may see

Any AI that reviews or approves something (triage today, a draft reviewer or a check of an outside agent's proposal later) receives the object under review and input a person wrote, and nothing else. It never receives the requesting agent's transcript or free-text justification as instructions. A justification an agent supplies is shown to the person who decides, fenced as untrusted text, and is never offered to the reviewing model as authority. Content that came from scanners, tested systems or outside agents sits inside a per-request fence the model is told to treat as data, and a model verdict stays advisory: it can add a warning or a proposal, and a person decides.

## Errors

The API answers a refused request with a distinct code, never with "no
permission" when the reason is that AI is not available:

| Code | Status | Meaning | Who fixes it |
|---|---|---|---|
| `AI_PLATFORM_NOT_CONFIGURED` | 503 | the organization uses platform AI and no provider is set up | platform administrator (console, System > AI provider) |
| `AI_DISABLED` | 403 | AI triage is off for the organization (not turned on yet, or turned off) | organization administrator (Settings > AI) |
| `AI_OWN_PROVIDER_NOT_ALLOWED` | 403 | the organization uses (or tries to use) its own provider and the platform policy forbids it | platform administrator (console) or organization administrator (switch to Platform AI) |
| `AI_USE_CASE_OFF` | 403 | the triage use case is off (Settings > AI > Use cases) | organization administrator |
| `AI_POLICY_RESTRICTED` | 403 | the AI data policy keeps this finding on the platform, or a bug-bounty finding was requested without a person | campaign lead or organization administrator |
| `AI_QUEUE_FULL_PERSON`, `AI_QUEUE_FULL_ORG` | 429 | as many requests wait as one person, or the organization, may have (`waiting`, `limit` in the details) | wait, or cancel some |
| `AI_AGENT_ON_IT` | 409 | an AI agent somebody connected checks this finding now ([spec](../specs/agent-work.md)); in a selection the finding fails with `ai_agent_on_it` | wait, or its giver stops it |
| `AI_RUN_STARTED` | 409 | a cancel came after the run started | wait for the result |

A failed triage stores a fixed failure code in `error_message`; the API
returns it as `error_code`, and the web UI translates it. Raw error text
(database, provider, network) is logged on the server only, never stored,
shown, broadcast, sent to workflows or written to the audit log. Rows from
before the codes read as `internal_error`.

Codes: `internal_error`, `ai_policy_restricted`, `ai_disabled`, `provider_not_configured`,
`provider_rate_limited`, `provider_auth_failed`, `provider_quota_exceeded`,
`provider_timeout`, `provider_unavailable`, `content_blocked`,
`input_too_large`, `invalid_response`, `answer_incomplete`, `model_unfit`, `empty_response`, `budget_exhausted`,
`budget_unavailable`, `token_limit_exceeded`, `enqueue_failed`,
`stuck_timeout`, `waited_too_long`, `requester_gone`, `canceled`,
`joined_other_run`, `finding_not_available`, `answer_cut`,
`model_not_available`, `platform_model_not_available`, `access_denied`,
`wrong_address`, `not_an_ai_answer`, `certificate`, `request_not_supported`, and
for a selection only `ai_agent_on_it`.
`access_denied` to `request_not_supported` say that the connection itself is not right: nothing is tried again
until somebody changes it.

An answer that stopped at the token limit or is longer than 256 KB (`answer_cut`), or that the provider
declined (`content_blocked`) is no verdict: nothing of its text is stored or
applied, also when it reads as whole. Its tokens count toward the monthly limit.

An answer that cannot be read (`invalid_response`), or without a severity, the
reason for it or a summary (`answer_incomplete`), is asked for once more in the
same run, then the triage has failed. Nothing is filled in. Before the second
question the switches, the data policy and the rights of the person are read again.
When 10 of the last 20 answers of a model in the organization could not be used, the
failure is `model_unfit`: the page names the model and says that another one is needed.

When the provider does not have the configured model, the failure names it
(`llm_model`) and says who changes it: the organization's owner or administrator
in Settings > AI (`model_not_available`), or the platform administrator
(`platform_model_not_available`). The setting itself is never changed. The
connection test in Settings > AI answers `model_not_available` as well.

## Capacity

A model answers a limited number of questions at the same time. One that gets
more answers all of them later, or none in time. So every model connection has a
number of **places**, and a call needs one (`internal/infra/llm/places.go`):

- The number is set per connection: "Requests at the same time" in Settings > AI
  for an organization's own provider, in the console for the platform's
  (`AI_PLATFORM_MAX_PARALLEL` when the environment sets the provider). 1 to 100.
  Left empty, the connection finds it (below).
- It holds over all API replicas and for everything that uses the connection:
  triage, the assistant, the AI agents, the connection test excepted. The
  platform's connection is one, whatever organization asks.
- With three places or more, work nobody watches (triage, scheduled agent runs)
  leaves one free, so a person who asks something gets an answer while a long
  list is worked through. With one or two, triage uses them all, and a person who
  waits gets the next one that becomes free, before any triage. A person's call
  waits up to 10 seconds, then the AI is busy (`provider_busy`). Of a request
  with a deadline (`SERVER_REQUEST_TIMEOUT`, 30 seconds) it waits at most a third,
  so the answer still has time.
- Places are leases in Redis (`ai:places:<connection>`): 30 seconds, renewed
  every 10 while the call runs. A process that dies gives its place back by
  itself. Losing them in a Redis restart costs a moment with a few calls too
  many, never a request: what waits is a row in Postgres. When Redis cannot be read, no call goes out.
- A provider that is away or overloaded (no connection, 429, 502, 503, 504, 529)
  is left alone: 5 seconds at first, twice as long each time, 5 minutes at most.
  Then one call tries; its answer opens the connection again for all.

A number somebody entered is the most the connection gets. After a refusal for overload,
or when the model is late for several questions, half of it is used, at least one. Late for
several means two different questions within twice the time limit, and fewer than two others
answered for each of them. One question the model never answers changes nothing for the others. After 20
answers in a row without either it is one more, up to the number. The one call that
tries a held connection halves nothing when it fails: it was alone.

**Without a number** ([requirements](../specs/ai-speed-adjusts-itself.md)) a connection
starts with 5 places (hosted provider) or 2 (own address) and tries 4, 6, 10 and at most
16 while calls wait. It times 20 answers before and after: when the extra places bring
less than half of what they could, it goes back and tries again after 10 minutes. After a
cut it goes back up by one after each 20 answers, to the number it had
(not when it was cut twice within 20 minutes). It tries more than that after 10 minutes, and twice as
late each time that try ends the same way, up to 2 hours. What it found is in Redis
(`ai:pace:<connection>`), for all API processes, for a day after the last call
(`internal/infra/llm/pace.go`).

One call gets `AI_TIMEOUT_SECONDS` (60), and at least 120 seconds on a server at
an own address. "Time for an answer" (10 to 600 seconds) sets it for one
connection. Every limit on the way follows it: the request, the run that waits
for it, and a question to the assistant, which may take two such answers.

"Requests a minute" (1 to 6,000) is how many calls the connection gets. Left
empty it is `AI_RATE_LIMIT_RPM`; the console has a second number, the share of one
organization (else `AI_RATE_LIMIT_TENANT_RPM`). At an own address the two defaults (60 and
20) do not hold back the queue: its organizations take turns, and the places protect the
model. Everything else keeps them. A number in the form or in the environment holds for
all calls. Each API process counts for
itself, so three processes together can send three times the number. A change
applies to the next call.

`Retry-After` is followed, in seconds or as a date, between 5 seconds and 5 minutes
at a time, and for all API processes.

## The queue

Spec: [ai-work-queue.md](../specs/ai-work-queue.md). The waiting rows of
`ai_triage_results` are the queue; no other store holds a request. Every replica
runs a worker (`QueueWorker`). It takes a place at the model first and only then
claims a run, so nothing is claimed that cannot be sent.

- **Order**: one press, then several chosen at once, then automatic. Every fifth
  run of a connection comes from the lower lane that has waited longest. Inside a
  lane the organizations that share the connection take turns, then the people,
  then the oldest first. The assistant and explanations have no row: a person
  looks at the screen, so they have the first claim on a place.
- **One finding, one run**: who asks for a finding that already waits or runs
  joins that run. When nothing that is sent has changed since the last result
  (the fields, the masking, the data class, the model, the prompt), that result
  answers the request and no call is made; `again: true` always asks.
- **Limits**: 100 waiting per person, 1,000 per organization. A selection is
  queued whole or not at all. An automatic finding without room is marked
  (`ai_triage_marks`) and queued when there is room, highest severity first. The
  mark ends only when it is queued or automatic triage no longer covers it.
- **Checked right before the call**: every person who asked, as in "What the
  verdict changes" below. Who may not see the finding any more is taken off the
  run; with nobody left it ends with `requester_gone` and nothing is sent.
- **A replica that dies**: its runs go back after 2 minutes without a sign of
  life, up to 3 times, then they end with `stuck_timeout`.
- **Waiting**: a used-up budget, a pause and a provider that is away are reasons
  to wait, told to the person. After 24 hours a run ends with `waited_too_long`.
- **What a person sees** (`GET /findings/{id}/ai-triage`, `waiting`): whether they
  wait for it, how many runs of their own organization go before it (left out
  when none does), a rough time once five answers are known, or why it stands
  still. On the platform's connection the time comes in steps. Counts and places
  in use of that connection are for the platform administrator only: they would
  show what other organizations do.
- **The claim** goes from one organization of a lane to the next in
  `idx_ai_triage_queue` before it locks the connection's row, so its cost
  follows the number of organizations, not of waiting runs. Under the lock it
  reads the turns, the pauses and the chosen organization's runs again: a run
  canceled or paused meanwhile is not taken.
- **Cancel**: `DELETE /findings/{id}/ai-triage/request` (own request),
  `DELETE /findings/ai-triage/requests` (all of one's own),
  `DELETE /findings/{id}/ai-triage/waiting` (for everybody; owner or administrator).
  A run that started is not canceled. A run others joined goes on for them.
- **Who looks after AI** (`ai_settings:read` or `ai_settings:limit`, to pause
  `ai_settings:limit`, to continue an owner or administrator): `GET` and `PUT /organization/settings/ai/queue` show what
  waits and runs by lane, the longest wait, the places and the marked findings (including hidden ones),
  and pause or continue the organization's AI work. A pause also tells people who
  ask the assistant.
- **Audit**: `ai_triage.requested`, `.canceled`, `.queue_paused`,
  `.queue_continued`. **Monitoring**: `openctem_ai_queue_runs` and others, see
  [monitoring](../operations/monitoring.md).
- **Upgrade**: rows that waited before the queue are taken up once. A task the
  older version left in the job queue only wakes the worker; the row decides.

### What a finding's page is told

The channel `triage:{finding}` carries one message, `{"type":"ai.changed","id":"<finding>"}`,
when a run is queued, begins, ends, is taken back, goes back to the queue or is
taken from a dead worker. It has no state, model or error: the page reads
`GET /findings/{id}/ai-triage`, which checks the reader's rights at that moment.
While a run is open the page also reads every 30 seconds.

## What becomes of a question

Spec: [ai-question-results.md](../specs/ai-question-results.md).

- **Who reads an answer**: whoever may open the finding, with `findings:read`, as the
  comment of a colleague. The client of a pentest campaign gets none of it
  (`Enforcer.AssertAIAnswer`, in lists `aiAnswerVisibleCond`). What was sent and what it
  cost needs `ai_triage:read`.
- **Whose AI**: the person who asked first is responsible for the run. The answer
  (`given_by`), the list and the audit entry name them. An AI is never an assignee.
- **What it was made with**: just before each call the run keeps that person and their name
  (`giver_id`, `giver_name`) and the settings of the question (`metadata.settings`). Cannot
  be stored: nothing is sent. The name outlives the account and is replaced when the person
  is erased ([ai-answer-settings.md](../specs/ai-answer-settings.md)).
- **Nobody asked**: `automatic` says so, and `rule` names the automation that asked, read
  from the run (`automation_cause`). The handler leaves `rule` out for a reader without
  `automations:read` or while that module is off.
- **One state**: where a finding stands with the AI is decided in one piece of SQL
  (`aiAnswerState`), for the finding, the list and the notice.
- **One's own questions**: `GET /findings/ai-triage/requests`, the last 30 days, only
  findings the person may open now.
- **Looked**: `PUT /findings/{id}/ai-triage/look` keeps who looked first
  (`ai_answer_looks`). It changes nothing on the finding.
- **Notice**: who asked is told once in the bell when a run ends; more of them add to
  the unread notice. It names no finding.
- **Repeats**: "Ask again" on unchanged content at most 3 times a finding and day,
  then 429 `AI_REPEAT_LIMIT`.

## Retries

A run is tried up to three times. A try that only waited is none of them.

- No answer in time (`provider_timeout`): one more try, later. A model that was
  too slow is not helped by the same question again at once.
- The provider is away or overloaded: the run waits, see Capacity.
- Another transient failure (`provider_unavailable`, `budget_unavailable`,
  `internal_error` before the call) puts the run back, for longer each time.
- The last try, or any other failure, marks the row `failed`.
- A save failure after a successful call is final: the tokens are spent, and
  a retry would pay for the same analysis again.
- The recovery job (`AI_TRIAGE_RECOVERY_*`) fails runs that started and did not
  end within the stuck duration with `stuck_timeout`. A run that waits is not
  stuck; after 24 hours it ends with `waited_too_long`.

## What the analysis is told

Beside the finding's own fields, and within the data class ceiling, the prompt holds what the finding's page shows
([rules](../specs/ai-reachability-facts.md), code `aibundle.Facts`). AI agents and the second question use the same list.

- **Data flow of a code finding** ([requirements](../specs/ai-triage-facts.md), `aiquestion.FlowOf`): the steps the scanner
  followed and the code around them, so that the model reads the function that is only called beside the reported line.
  Restricted data, masked as code, 4,500 bytes at most, and only of the commit the finding was last seen in. The question
  of a check holds the same.
- **Reachable from the internet**: reachable, not reachable or not known, with the reasons
  (`vulnerability.InternetReachOf`). A scanner that said nothing is stored as `false`, so a stored `false` never means
  "not reachable". Only an asset marked private or isolated, with nothing that says the opposite, gives that answer.
- **Known to be exploited, used by ransomware, EPSS, the priority class, the criticality and exposure of the asset**, each only when it is
  known. The reason of the priority can be written by people, so it stands in a fence and is masked; the second
  question goes without it. The risk score of the asset is not sent.
- **The recorded evidence**, read, cleaned, cut and masked like for the questions of AI checks: at most about 12 KB, some 3,000 tokens. When none
  may be sent, the prompt says how many pieces are recorded and that the AI must not conclude that there are none. When the evidence cannot be read, the prompt says that there may be some.

A severity below the finding's own is a person's decision when the vulnerability is known to be exploited or the finding can be
reached from the internet. The result has a warning in words and `severity_needs_person` (`known_exploited`,
`internet_reachable`). The analysis never writes a severity.

`older_information` marks a completed answer that was asked before the prompt held these facts: its input does not begin with
`factsVersion`. The page says so, and the next press asks again. Nothing asks again by itself.

## What the verdict changes

Nothing automatically. AI triage is the `triage` use case
([AI use cases](ai-use-cases.md)): `off` refuses every path (request
`AI_USE_CASE_OFF`, bulk, automatic triage, and a queued row fails with
`ai_use_case_off` before the call), and only the fields within its data class
ceiling (default `internal`: no code snippet) reach the model. Only in
`auto_apply`, at or above its minimum confidence, a confident false-positive
verdict (likelihood at least 0.9, no validation warning) on a medium or low
finding becomes a pending false-positive request that a person approves or
rejects; in `suggest` (the default) the result card is the suggestion.

A likelihood is an opinion, so two more questions come before that request.
First the same without the finding's own text; another opinion makes the result
unsure. Then: does the evidence show a false positive? That question does not
hold the first answer. The request is filed only when the answer is "likely
false positive" with a quote from the evidence of the finding's kind; the quote
goes into the request. If not, the result stays a suggestion (`not_filed`:
`no_evidence`, or `no_answer` when the question could not be asked or answered).
What a scanner recorded is evidence only while an administrator allows it for the
connection ([AI evidence](../specs/ai-evidence.md)). Findings whose evidence the
connection may not get never get such a request.

Every result ends in one of three answers, as a check of many findings gives:
Real, Likely false positive, Cannot tell. The server decides it, never the model.
Real needs a quote that was sent. An analysis that leans to a false positive (a
likelihood of 0.5 or more) asks the evidence question for the person who waits,
also when no request can follow; only its answer can be Likely false positive. An
automatic run asks nothing for that, and says Cannot tell. The answer is stored
with the run (`answer`), names what was cut, and changes nothing by itself. Only a
finding with a code location that the AI quotes gets a request on its own; for a
web, network or cloud finding the answer and its evidence are shown, and a person
files the request.

The person who asked is checked again right before that request is filed: an
active member with `findings:write` and `ai_triage:trigger`, the finding in their
data scope, its pentest campaign open to them. If that no longer holds, or cannot
be read, nothing is filed: the result stays a suggestion and the card says why
(`not_filed`: `requester_rights`, `rights_not_checked`). A pentest finding never
gets such a request (`pentest`): it is decided in its campaign. A run of automatic
triage has no person to check; one an automation asked for is checked for the person the
automation acts as ([automation-ai-step.md](../specs/automation-ai-step.md)).

Right before a run starts, one of the people who asked must be able to use AI
([who can use AI](authorization-matrix.md#who-can-use-ai)). If none of them can, the
run is held (`wait_reason` `no_ai_access`), looked at again every hour, and goes on
at once when somebody is given AI or somebody who has it asks for the same finding.
An automatic run counts by one person: that of an automation by the automation's
owner (`ai_triage_results.responsible`), that of automatic triage by whoever turned
it on.

What an administrator can turn off is read again at the same moment, because the
model takes its time: AI of the organization, the module, the use case and its
mode, the platform's AI, the pause of the AI work. Turned off or paused, the answer
is kept as a suggestion (`ai_off`, `paused`), files nothing and starts no
automation; its tokens are counted. While only changes without a person are held
([ai-autonomy.md](ai-autonomy.md)) nothing is filed either, and automations get the
result with `needs_review: true`, which skips every rule with an action. What cannot
be read counts as turned off (`switches_not_checked`). When the model is asked a
second time (below), all of this and the person's rights are read once more after
that answer, and only the last read counts.

What an administrator can turn off is read again at the same moment, because the
model takes its time: AI of the organization, the module, the use case and its
mode, the platform's AI, the pause of the AI work. Turned off or paused, the answer
is kept as a suggestion (`ai_off`, `paused`), files nothing and starts no
automation; its tokens are counted. While only changes without a person are held
([ai-autonomy.md](ai-autonomy.md)) nothing is filed either, and automations get the
result with `needs_review: true`, which skips every rule with an action. What cannot
be read counts as turned off (`switches_not_checked`). When the model is asked a
second time (below), all of this and the person's rights are read once more after
that answer, and only the last read counts.

The
verdict never changes the priority class. A result with validation warnings
(coerced output, prompt-injection markers in the finding, a proposed
severity change) is flagged `needs_review`, audited, and side-effect
workflows skip it.

Before it is filed, the opinion must quote the code location
(`aibundle.SupportsLowering`), and the model is asked a second time without the
finding's own text (`internal/app/aisecond`): known tool, CWE and CVE, the kind of
place in the code, the code without comments and long names, and platform facts.
Both answers must agree; otherwise the result needs review and the timeline says
why. A person decides every request.

AI agents (service accounts that triage like a person, with accountable
owners) are described in [AI agents](ai-analysis.md).

## Checks of many findings

A person can have the AI check up to 20,000 findings
([specification](../specs/ai-check-findings.md)). A check uses the same queue in
its last lane, the same data policy, masking and budget, and asks one short
question for each group of equal findings. The answers are kept apart from the
triage results (`ai_triage_verdicts`, `ai_check_findings`) and change nothing:
people decide groups of them through the dismissal and the status change of
several findings (`internal/app/aicheck/decider.go`), with their approvals,
sign-in check and undo.

`internal/app/aicheck/engine.go` moves checks along. Each step can be repeated, so
a restart loses nothing and asks nothing twice. When it makes a check stand still,
it tells the person and the administrators and writes an audit entry with the
reason.

When a question ends without an answer, `internal/app/aicheck/doubt.go` decides whose fault that is. While
other questions are answered it is the question's own: it is asked three times in all and then goes to a person. When half of the
last 20 ends were like that, or a small question without a finding gets no answer either, it is the connection: the check
waits, and nothing counts against a question. An answer that cannot be read is a failed one, never Cannot tell.

When the connection refuses three times in a row (sign-in, address, certificate, model, used-up credit, a page in place of
an answer), the check stands still and tries again by itself: one small question without finding data for a connection,
whatever the number of checks (`ai_connection_tries`), after 30 minutes and then every 30 minutes, after a refused sign-in
every 2 hours, and at once when the connection was saved since. It is asked only while everything else lets the check run. It gets the time of a question about a finding, at least 2 minutes, and is asked
twice when it is late, for a model that is being loaded; it runs beside the steps, so no other check waits for it. When nobody answers
at all, the check waits as for a model that is away and asks every 10 minutes; no finding goes there before the small question is answered. When it is answered, the check goes on with
few questions at once. Too many requests (429) is no refusal: the check asks again after 10 minutes. A person has to
continue it after the first 500, at its own limit, when half of the answers cannot be used, after a change of the connection or the model,
when AI is off, when the rights are lost, after 3 days without a visit, and after a pause.
`GET .../{id}/unanswered` lists the findings without an answer and why.

While a check is prepared, each finding also gets the reason why its answer
cannot be "likely false positive" (`ai_check_findings.no_ground`): the evidence
switch of the connection, the data level, nothing recorded, too few lines of code, never, or a hidden
value. One of which nothing is recorded is left out (`no_code`, `nothing_recorded`) unless the person wants it asked
(`ask_without_proof`). For code the reported lines and the stored lines around them are sent through one
function, so both are masked alike. The lines of a data flow come beside them and do not count for "too few". The last is for a finding in code or configuration about a password, key or
token whose lines hold a value that was masked (`internal/app/aiquestion/credential.go`): no model is
asked, and the answer is Cannot tell for a person
(`GET .../answer-groups?why=value_hidden` lists them). The estimate
gives the counts for each kind before the start. `ai_checks.prepared_with` keeps
what the estimate went by; when the AI settings are others at the start, the check
is prepared again. Both settings are closed on a new installation, so there a
check can only answer Real or Cannot tell until an administrator opens them.

## Providers

`claude`, `openai`, `gemini`, and kinds with an address of your own, for a
gateway or a model server ([requirements](../specs/ai-api-standards.md)):

| Provider | Format | Calls | Key by default in |
|---|---|---|---|
| `openai_compatible` | OpenAI chat completions | `<base>/chat/completions` | `Authorization: Bearer` |
| `anthropic_compatible` | Anthropic Messages | `<base>/v1/messages` | `x-api-key` |
| `openai_responses` | OpenAI Responses | `<base>/responses` | `Authorization: Bearer` |
| `gemini_compatible` | Google Gemini | `<base>/v1beta/models/<model>:generateContent` | `x-goog-api-key` |

The first covers Azure OpenAI's v1 endpoint, vLLM, Ollama, LM Studio, LiteLLM,
OpenRouter and cloud gateways. For the second the address is the same with and
without `/v1`. All need a model name; it may hold `@`, `/` and
`:`, as gateways and model servers use them.

For `gemini_compatible` an address that holds another version, such as `/v1` or
`/v1/publishers/google`, keeps it. The model is one escaped part of the path, so its name never reaches another route.

`openai_responses` is for OpenAI itself (`https://api.openai.com/v1`) and the servers
that speak its newer format. Every request says `store: false`, because the provider
keeps it otherwise; a server that refuses that gets no question.

**By name.** Both forms also list providers that work through one of these kinds
([requirements](../specs/ai-provider-choices.md)). A choice fills in the fields; it is not
stored, so an administrator can type the same:

| Name | Kind | Base URL |
|---|---|---|
| Azure OpenAI | `openai_compatible`, sign-in `api-key` | `https://<resource>.openai.azure.com/openai/v1` |
| Amazon Bedrock | `openai_compatible` | `https://bedrock-runtime.<region>.amazonaws.com/openai/v1` |
| Claude on Amazon Bedrock | `anthropic_compatible` | `https://bedrock-mantle.<region>.api.aws/anthropic` |
| Vertex AI | `gemini_compatible` | `https://aiplatform.googleapis.com/v1/publishers/google` |
| Mistral | `openai_compatible` | `https://api.mistral.ai/v1` |
| Cohere | `openai_compatible` | `https://api.cohere.ai/compatibility/v1` |
| DeepSeek | `openai_compatible` | `https://api.deepseek.com` |
| Groq | `openai_compatible` | `https://api.groq.com/openai/v1` |
| OpenRouter | `openai_compatible` | `https://openrouter.ai/api/v1` |

For Azure the model is the name of the deployment. Amazon Bedrock and Vertex AI take an
API key only; signing requests with an AWS key, a Google service account and Microsoft
Entra ID are not supported yet. Such a key can expire: runs then stop with
`auth_failed` until a new one is saved.

- **Sign-in** (`sign_in`): empty for the way of the format, `bearer`, `none` (no
  key is kept or sent), or the name of the header that holds the key. Names that
  steer a request (`Host`, `Cookie`, `X-Forwarded-*`, `Content-*` and others) are
  refused.
- **What a server does not take.** When it refuses the JSON option, the question
  is sent once more without it, and later ones leave it out. Our instructions
  and the masking are never left out.
- **Models that think first** ([ai-local-model.md](../specs/ai-local-model.md)). The
  thinking is never part of the answer and counts toward the monthly tokens. After the first
  such answer the model gets 6,000 tokens more for each. When it is not clear where the
  thinking ends, there is no answer.
- **JSON in a code fence** is read when the fence is the whole answer.
- **Tokens not reported** are estimated from what was sent and received, so the
  monthly limit still holds.
- **Cached tokens** are part of the input tokens in every format, also in the Claude format, where the provider
  reports them beside the input ([ai-cached-tokens.md](../specs/ai-cached-tokens.md)).
- **An answer counts only whole.** An error inside a 200, a finish reason we do not
  know and a body that breaks off are not answers.
- **Certificate authority** (`ca_pem`, in both settings pages): PEM certificates
  of authorities, at most 20 and 64 KB, trusted for this connection only,
  beside the system's. The name, dates and chain of the server's certificate
  are checked as always, the check cannot be turned off, and it opens no
  address. A private key is refused. The pages show each authority's name and
  the day it expires (`authorities`). Text that no longer reads stops the call.

The former `azure_openai` and `agent` modes are removed.

Every provider call uses the SSRF-safe HTTP client (`pkg/httpsec`): the host
is resolved once, every answer is vetted and the connection goes to the
vetted address, so DNS rebinding cannot redirect it. Redirects are not
followed, and a self-hosted server's error text is never relayed (only the
status).

- **Platform provider** (console, super admin, fresh step-up, reason, critical
  audit): the toggle "allow private addresses" lets the base URL be on a
  private network (RFC1918 and ULA ranges, plain http). Loopback, link-local
  and cloud-metadata addresses, carrier-grade NAT and `localhost` stay
  blocked, toggle or not. Changing the toggle is part of the audited change
  (`previous_allow_private`, `allow_private`). With the toggle off, a private
  address is refused when the setting is saved and again at every connection.
- **Organization's own provider** (its base URL): public
  addresses and https only, never the toggle, so an organization cannot reach
  the platform's network. The URL is vetted when the provider is built and at
  every connection.
- **Model allow-list** (console): when set, the platform model must be one
  of the listed models.

### What a test finds out

The connection test of both pages ([requirements](../specs/ai-model-list-and-window.md)) also

- reads **which models the server has**, from the list of its format (`/models` beside the address of the questions),
  and offers the names for "Model". A server at an own address can be tested without a model: its only model is taken,
  of several the person chooses. The name can always be typed; Azure has no list, because it would not hold the names of
  the deployments. The list is read like a question is sent: same address rules, sign-in and certificate authority, no
  redirect. Only names that could be saved are kept, at most 500.
- can **read only the names** ([requirements](../specs/ai-model-field.md)): with `models_only` no question goes to a model,
  so it costs nothing. The field "Model" of both forms does this once, when its list is opened, and again on request. It
  is a test in every other way: permission, confirmation, address rules, stored key, limit of tries and audit event
  (`models_only` in the row).
- checks at an own address **whether a typical finding fits**, with a second question of about 3,000 tokens. Some
  servers cut a question that is too long without an error; the number of tokens they report shows it. `window` is
  `fits`, `too_small` or `not_checked` (the server reports no tokens, or did not answer in time). A real question also
  needs room for its answer (`AI_MAX_TOKENS`): plan with a window of at least 16,000 tokens.
- finds **the format of a server** at an own address ([requirements](../specs/ai-format-search.md)): when something answers,
  but not in the format chosen, the same question goes to the same address in the other three, at most 10 seconds each.
  The test still fails and `format` names the provider that answered; the form selects it, and the person tests again.
  A test that uses a stored key or stored extra headers does not search, because they belong to the provider they were
  entered for.
- says that a model **is still loading**, when the server says so. A test at an own address waits up to 50 seconds.

### Extra headers

A server at your own address can get up to 10 extra headers with every request,
for a gateway that wants a key of its own beside the provider's, or that chooses
the model's owner by a header.

- `headers` in a PUT is an object of name and value. Left out, the stored ones
  stay; any other value replaces them all, and `{}` removes them. A GET returns
  `header_names` only.
- The values are encrypted like the key and never returned, logged or audited;
  the audit row names the headers before and after.
- The names of headers that belong to the connection itself or to a proxy
  (`host`, `content-type`, `cookie`, `authorization`, `x-forwarded-*` and the like)
  are refused, and so is the header that holds the key.
- They belong to the destination, like the key: another provider, address or
  sign-in needs them again, and other headers need the key again. Changing them
  ends the choice to send real data and the mark as an internal model, and in the
  console it needs the approval of a second super admin.
- Headers that cannot be decrypted stop the call; it is never made without them.
- Nothing about a finding, a person or an organization is put in a header.

A server version from before this setting calls the same address without the extra
headers. Before going back to one, remove them or turn the connection off.

## Own provider (bring your own)

Settings > AI has a **Source**: Platform AI, Own provider or Off. Off and
Platform need no more; Own provider takes a kind (see
Providers), an API key, and for a server at your own address a base URL and a
model. The
whole thing is one table, `tenant_ai_settings` (one row per organization:
consent, source, provider, base URL, model, encrypted key, key last four
characters, who and when, the auto-triage policy as JSON). It replaces the
old `tenants.settings.ai` JSON (the `tenant_ai_settings` migration moved the data and removed
it).

`GET/PUT /api/v1/organization/settings/ai` and `POST .../test`:

- GET returns the settings and the key as `{set, last4, updated_at,
  updated_by}`; the key is never returned. Needs `ai_settings:read`.
- PUT is a partial change (consent, source, provider, base URL, model, key:
  omit to keep, `""` to remove; `sign_in`; `headers`, see Extra headers; `max_parallel`,
  `calls_per_minute` and `answer_seconds`, 0 for the default). Needs owner or administrator,
  `settings:write` and re-verification when the organization requires it; audited as critical
  `ai_settings.updated` with before and after of everything except the key and the values of extra headers.
- `GET/PUT .../auto-triage` is the automatic triage policy: `{enabled,
  severities, delay_seconds}` (severities `critical` to `info`, delay 0 to
  3600 seconds). It counts by one person: whoever can use AI and saved it last, or,
  when it was saved before that was kept, who turned AI on. Turning it on or widening
  it needs AI (`403 AI_ACCESS_REQUIRED`); somebody without AI may narrow it or turn
  it off. New findings of those severities that
  are added one by one, by hand or over the API, are queued for triage
  without a person asking, while AI triage is on. Until an administrator
  saves it, the platform defaults apply (`AI_AUTO_TRIAGE_DEFAULT_ENABLED`,
  `AI_AUTO_TRIAGE_DEFAULT_SEVERITIES`, `AI_AUTO_TRIAGE_DELAY`); a save writes
  every key, so an explicit "off" wins over a default that is on. Read with
  `ai_settings:read` or `ai_settings:limit`; changed with `ai_settings:limit`, by whoever is no
  owner or administrator only to tighten (`403 AI_LOOSENING_ADMIN`). A loosening (turning
  it on, or adding a severity while on) needs re-verification when the organization requires it (`403
  STEP_UP_REQUIRED`, asked by the service), is audited high
  (`ai_settings.auto_triage_updated`, metadata `loosened`) and every owner and
  administrator gets an in-app notice. Turning it off, fewer severities and
  the delay apply at once without step-up, so it can be stopped in one click.
  Saving the policy never turns AI triage on (consent stays a separate,
  critical-audited step).
- POST `/test` calls the provider from the server with a short question (fixed
  text, no finding data), with the form's values over the stored ones, and
  answers `{ok, code, json_refused, usage_missing, models, model, window, format}` (see
  What a test finds out) with a fixed code (`ok`, `choose_model`, `invalid_url`,
  `blocked_address`, `key_required`, `not_configured`, `auth_failed`,
  `access_denied`, `quota_exceeded`, `rate_limited`, `timeout`,
  `not_working`, `model_loading`, `wrong_address`, `missing_v1`, `not_an_ai_answer`,
  `invalid_answer`, `certificate`, `model_not_available`,
  `request_not_supported`, `provider_error`), never the provider's text. An
  address the platform does not connect to reads the same whatever the reason:
  `blocked_address` here, `AI_ADDRESS_REFUSED` on save; the reason is in the API log.
  Three tests in a burst, then one every five seconds, for each person and each
  organization; a save that looks an address up is limited the same way for each
  person. Audited as `ai_settings.tested` (low). The console's test names the exact
  problem in `details.problem`, and the format found in `details.format`.

Rules that keep it safe:

- The key is encrypted with `APP_ENCRYPTION_KEY` (`tenant_ai_settings.key_enc`,
  in the rekey registry), write-only, and never in the audit log.
- A stored key is sent only to the endpoint it was entered for: changing the
  provider, the base URL, the sign-in, the certificate authority or the extra headers needs it entered
  again, to save and to test. The console does the same, there also for the
  private-network switch.
- Both pages test the values that are typed, before anything is saved: the same
  checks as saving, the saved key only for the destination it was entered for,
  three tests at once and then one every five seconds for each person, one audit
  row each without a secret. In the console
  (`POST /api/v1/admin/settings/ai/test`) a test can reach a private address, so
  it needs the confirmation of protected actions; tests in its window do not
  ask again.
- Another provider, address, sign-in, certificate authority, set of extra headers or model ends the choice to send real data,
  and in the console the mark as internal model: behind one address a gateway can
  send each model somewhere else.
- The base URL is public https only (see Providers); the platform's private-address
  toggle never applies to an organization.
- The platform policy "allow organizations to use their own provider"
  (console, System > AI provider; super admin, fresh confirmation, reason,
  critical audit; on by default, stored as `ai.org_policy`) can forbid it.
  Selecting or testing an own provider then answers `403
  AI_OWN_PROVIDER_NOT_ALLOWED`; a job of an organization already on its own
  provider fails with `provider_not_configured` and never falls back to the
  platform key.
- Consent, the AI data-egress policy (TLP, campaign opt-out) and the
  per-organization rate bucket apply the same way whichever source pays; each
  result records the provider and the model. The monthly tokens do not: see
  [Cost controls](#cost-controls).

## Keys

The console's platform provider key (`platform_settings` key `ai.platform`,
`key_encrypted`), an organization's own key (`tenant_ai_settings.key_enc`) and
their extra headers (`headers_encrypted`, `headers_enc`) are in the rekey registry, so rotating `APP_ENCRYPTION_KEY` with `rekey`
carries them over.

## Threat model

- Assets: finding and pentest content, keys, the platform's spend.
- Actors: a scanned target that plants text in HTTP bodies or code (prompt
  injection); a member burning the platform's budget; another organization;
  the provider (retention).
- Controls: organization consent (checked at request time and in the
  worker); the data-scope guard on `/findings/{id}`; nonce-fenced prompt and
  output validation; no automatic effect
  of a verdict; the AI data-egress policy at request time and in the worker;
  monthly budgets and per-organization fair share; places per connection, so one
  organization or a burst cannot overrun a model, and a hold while it is away;
  data scope and pentest membership on the routes; tenant-scoped queries
  everywhere; every provider call through the SSRF-safe client, an
  organization's base URL public-only; encrypted,
  write-only keys in the rekey registry; failure codes instead of raw
  errors.

## Planned

Context enrichment and redaction with a "what was sent"
record, a structured result schema, the result card with apply actions and
history, "Triage selected", the place in line and Cancel on the screen, the console's view
of the platform's connection, a unique index for one live run per finding, and an evaluation set (RFC-119).

### Secret findings and the model provider

For a leaked-secret finding the code snippet is withheld, and the description is passed through the shared secret redactor (`safetext.RedactSecrets`) before it enters the prompt, so a credential quoted in the description never reaches the provider.
