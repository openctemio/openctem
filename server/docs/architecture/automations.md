# Automations: how runs start and how many

Automations are the event rules at `/api/v1/workflows` ("When → If → Then"); design: [RFC-125](../rfcs/RFC-125-automation-simulate-and-go-live.md).
This page covers how an event becomes runs and the limits on them. A
redesign (a durable event journal, versions, retries) is **Planned**. Who a run acts as is covered in
[authorization-matrix.md](authorization-matrix.md), "Automation runs act as
one person".

## Flow

### Event to run

```mermaid
sequenceDiagram
  autonumber
  participant P as Producers: ingest, VulnerabilityService,<br/>scanrun, aitriage, manual POST /workflows/{id}/runs
  participant D as automation.WorkflowEventDispatcher
  participant S as automation.WorkflowService.TriggerWorkflow
  participant R as WorkflowRunRepository
  participant X as automation.WorkflowExecutor
  P->>D: DispatchFindingsCreated, DispatchFindingStatusChanged,<br/>DispatchAssetsDiscovered, DispatchScanCompleted, DispatchAITriageEvent
  Note over D: async goroutine, panic recovery, 60 s dispatch context
  D->>D: restrictedSubject / restrictedAssets: private program assets start nothing (fail closed)
  D->>D: findMatchingWorkflows: module workflows on, ListActiveWithTriggerType(tenant)
  D->>D: matchesTriggerFilters: severity_filter, tool_filter, source_filter
  D->>D: loopBlocked(cause): same automation, depth over 3, not allow_automation_triggers
  D->>S: TriggerWorkflow(subject, idempotency key, SubjectCooldown)
  S->>S: GetWithGraph, tenant match else 404, is_active
  S->>R: HasRecentSubjectRun (10 min) when cooldown applies
  S->>S: runGraph: live = published version, simulate = draft
  S->>R: CreateRunIfUnderLimit: automation row FOR UPDATE, hourly and active counts
  alt over a limit
    R-->>D: THROTTLED or MAX_CONCURRENT_RUNS, rest of the batch stops
  else
    S->>R: node runs created, audit workflow_run.triggered
    S->>X: ExecuteAsyncWithTenant
    X->>X: slot: 10 per tenant, 50 total, wait 30 min max
    X->>X: ExecuteWithTenant: tenant check, pinned version, executeGraph
  end
```

### Step execution

```mermaid
flowchart TD
  T["trigger node"] --> N{"next ready node"}
  N -->|"condition"| C["DefaultConditionEvaluator: path OP value, 500 chars max, depth 10"]
  C -->|"yes/no edge not taken"| SK["skipped: condition_false"]
  N -->|"action or notification"| CAP{"live and changes >= max_changes_per_run?"}
  CAP -->|"yes"| PA["run paused: blast_radius"]
  CAP -->|"no"| AZ["authorizeStep: principal holds the step permission,<br/>subject findings and assets in scope"]
  AZ -->|"refused"| F["step failed: not authorized"]
  AZ -->|"ok"| M{"run mode"}
  M -->|"simulate"| EV["Evaluator: read-only, records trace and simulated delivery"]
  M -->|"live"| H["action handler or notification handler,<br/>ctx carries AutomationCause, 30 s timeout"]
  H --> D["delivery recorded for tickets and notifications"]
  F --> DS["downstream steps skipped: unreachable"]
```

The principal (`runPrincipal`): the person who ran a manual run, else the automation's owner (`created_by`, set
when it is published or switched on, `takeOwnership`). A finding batch larger than 500 (`maxFindingsPerDispatch`) is cut to its first 500 before
`finding_created` runs are started; the rest start nothing and only a log warning records it.

## The catalog: what the engine runs

`GET /api/v1/workflows/catalog` (`automations:read`) lists every
trigger, action and notification type the engine runs, in builder order,
with the permission each needs and whether the caller holds it. The console
builds its palette from this answer, and the API refuses a node of any other
type. The lists live in `pkg/domain/automation/catalog.go`; `IsValid` on
each type is built from them.

| Kind | Types |
|---|---|
| Trigger | `manual`, `finding_created`, `finding_status_changed`, `asset_discovered`, `scan_completed`, `ai_triage_completed`, `ai_triage_failed` |
| Action | `assign_user`, `update_status` (to `confirmed` or `in_progress` only), `add_tags`, `remove_tags`, `create_ticket`, `update_ticket`, `trigger_scan`, `trigger_ai_triage`, `request_false_positive`, `request_risk_acceptance` |
| Notification | `slack`, `teams`, `email`, `webhook` (a registered integration: the builder's "Send to" lists the organization's channels of that kind by name and stores the chosen one as `notification_config.integration_id`; e-mail needs none) |

**Removed types.** The `schedule`, `finding_age`, `finding_updated` and
`webhook` triggers, the `assign_team`, `update_priority`, `run_script`,
`http_request` and `trigger_pipeline` actions and the `pagerduty`
notification never ran (nothing fired them, or every run failed or was
refused) and are no longer types. Migration `automations_removed_types`
switched off every automation that still held one and set
`automations.disabled_reason = uses_removed_type`; nothing was deleted, and
the stored headers of `http_request` nodes were dropped (they were often
credentials in plain config). Such an automation stays readable
(`disabled_reason` and `unsupported_features` on `GET /workflows/{id}`), and
cannot be switched on until the node is replaced; saving a graph of known
types clears the reason. Scans keep their own schedules; a sweep schedule for
rules (a saved filter evaluated on a schedule, for digests and periodic
sweeps) is designed separately and is not a trigger yet.

Saving an automation writes its row, its nodes and its edges in one
transaction (create, a graph save that replaces every node and edge, and
delete): a failure part way leaves the stored automation as it was.

### Values in a notification step

The title, body, severity and link of a notification step may name values of the run
and of its event (`internal/app/automation/placeholders.go`):

| Placeholder | Value |
|---|---|
| `{{.tenant_id}}`, `{{.run_id}}`, `{{.workflow_id}}`, `{{.node_key}}` | the run |
| `{{.trigger.<name>}}` | one value of the event: `event_type`, `finding_id`, `triage_id`, `severity_assessment`, `severity_justification`, `risk_score`, `exploitability`, `exploitability_details`, `business_impact`, `priority_rank`, `false_positive_likelihood`, `false_positive_reason`, `summary`, `needs_review`, `validation_warnings`, `error_message`, `asset_count`, `internet_facing`, `internet_facing_count`, `truncated`, `assets` (their names) |
| `{{.trigger.finding.<field>}}` | `id`, `title`, `severity`, `status`, `source`, `tool_name`, `asset_id` |
| `{{.trigger.asset.<field>}}` | `id`, `name`, `type`, `exposure`, `internet_facing`, `criticality`, `discovery_source`, `discovery_tool` |
| `{{.trigger.scan.<field>}}` | `run_id`, `scan_workflow_id`, `scan_id`, `status`, `trigger_type`, `total_findings`, `completed_at` |
| `{{.trigger.changes.<field>}}` | `old_status`, `new_status` |

An object without a field (`{{.trigger.finding}}`) lists its fields. The text is read
once: a value is text, never read as a placeholder. A name outside the list, or one the
event does not have, stays as written. Each value is masked, then cut to 2,000
characters; in the link it is escaped.

**Pentest findings.** A step about a pentest finding runs only for a person who is a member of its campaign
or an administrator; for anybody else the finding does not exist (404). A notification step never sends one,
whoever runs the automation and whatever its text says: like a ticket step it is refused
(`internal/app/automation/message_gate.go`), in `simulate` and in the preview of a draft too. This also keeps the campaign's TLP. A finding
that cannot be read is not sent.

**What a webhook receives.** `event_type` `workflow_notification`, the title, body, severity and link of the
step, `finding_id` when the run is about one finding, and an `idempotency_key` (also the `webhook-id` header) that
belongs to this step of this run: a receiver that has seen it drops the copy. The finding is the one the check above
has read in the automation's organization; the receiver reads the rest of it with rights of its own. Payload and signature:
[Notification system](notification-system.md#generic-webhook-payload).

## Versions and mode

The nodes and edges of an automation are its **draft**. `POST
/api/v1/workflows/{id}/publish` stores the draft as an immutable row of
`automation_versions` (definition, SHA-256 digest, risk class, publisher)
and makes it the **published version**: the automation switches to
`mode = live` and `published_version_id` points at it. The previous
published version becomes `superseded`.

| Mode | Runs execute | Effects |
|---|---|---|
| `simulate` (every new automation) | the draft | none: action and notification steps record what they would do |
| `live` | the published version, pinned when the run is created | the steps act |

- A run pins its version (`automation_runs.version_id`, `mode`). Editing the
  draft never changes a live automation, nor a run already created; an
  unpublished trigger change never changes what starts it (the dispatcher
  matches a live automation on its published trigger).
- `draft_changed` on `GET /workflows/{id}` says the draft differs from the
  published version (digest of the steps, ignoring node positions).
- `POST /workflows/{id}/versions/{version_id}/rollback` publishes an older
  definition again as a new version; history keeps every version
  (`GET /workflows/{id}/versions`, `GET /workflows/{id}/versions/{version_id}`).
- `PUT /workflows/{id}/mode {"mode":"simulate"}` switches back in one call
  and keeps the published version. Live is reached only by publishing.
- **Owner.** Publishing (and switching on) makes the caller the owner live
  runs act as. Editing the draft does not change the owner any more: a draft
  only simulates, and nothing an editor changes acts before someone publishes
  it. Switching on, publishing, rolling back and continuing a paused run need a
  person: a request without one (a key that belongs to the organization) is
  refused with 403. Such a key can switch an automation off. Publishing needs the permission of every step of the definition it
  stores: the service runs the check on that exact definition (a concurrent
  draft edit cannot slip an unchecked step in), and stores the version and
  switches the automation live in one transaction. Rollback checks the old
  definition the same way and validates its graph like a publish does.
- **Permissions of a live automation.** Switching a live automation on, and
  a manual run of it, need the permissions of the steps that run: its
  published version (switching on also needs the draft's, as any change to
  the draft does).
- The draft cannot be replaced while a simulate run of it waits or runs;
  live runs do not block an edit. Run steps keep the node id of the
  definition they ran (the foreign key to the draft's nodes is gone, so
  replacing the draft no longer deletes earlier runs' step history).
- **Upgrade.** Migration `automation_versions` makes every automation that
  is switched on version 1, published by its owner, live, so working rules
  keep acting. Automations that are off stay in simulate without a version.
  The migration cannot compute the Go canonical digest, so those rows carry
  the placeholder `backfill` until the API stores `Definition.Digest()` for
  them at startup (idempotent). The mode checks are added `NOT VALID` and
  validated by the next migration.

### Simulate by construction, the run trace and deliveries

An action or notification step is either **executed** (the handlers, which
hold the services that change data, open tickets, start scans and send
messages) or **evaluated** (`internal/app/automation/evaluate.go`). A simulate
run reaches only the evaluator, whose single dependency is a read-only finding
reader: by type it cannot write or reach the network. A unit test walks the
evaluator's fields and fails if anything else appears there, and another runs
an automation whose live handlers call a fake server: in simulate the server
receives nothing. The step's permission and the subject's scope are still
checked for the owner before evaluation, so a simulation also shows steps the
owner may not run.

Each step records a trace on `automation_run_steps`: `in_count` (subjects
that reached it), `out_count` (acted on, or would act on) and `skipped`, per
reason (`condition_false`, `branch_not_taken`, `both_answers`, `no_change`, `no_subject`,
`refused:not_authorized`, `refused:pentest_message` in a preview, and for a ticket step that filed nothing
`held:below_threshold`, `held:daily_cap` or `held:waiting_status` (the connection's create policy; the last waits for its create-from status) or
`held:finding_held` (the finding waits for verification)), and for a message `held:severity_off` (the channel does not want its severity). The run view shows
such a step as Held with the reason, not as completed. Every notification and ticket step records a
delivery in `automation_deliveries`: channel, target, mode, status
(`simulated`, never sent; `sent`, `failed`, `held` by a create policy, because the finding waits for verification, or because the channel does not want the severity),
attempts, external reference, and a payload limited to an allow-list
(title, severity, subject, provider, project, issue type, repository, body
length): never a body, headers or a secret.

- `GET /workflow-runs/{id}` returns the steps with their trace, the
  deliveries and `retained_until`.
- `GET /workflows/{id}/trace?mode=simulate&days=30` sums the trace and the
  deliveries per channel over the window.
- **Scope.** Runs record the finding or asset their trigger names
  (`subject_id`). A run about a subject outside the caller's data scope, or
  about a pentest finding of a campaign the caller is not a member of
  (administrators excepted), is not listed and answers 404, and the trace counts only runs the caller may
  see (runs without a subject, such as a finished scan, are visible to every
  reader).
- **Retention.** Simulate runs are kept 30 days, live runs and their
  deliveries 180 days; the `automation-run-retention` controller (every 6
  hours, one replica) deletes older finished runs in batches.

### Which steps run

One rule (`stepReached`, `internal/app/automation/steps_reached.go`) decides
for a live run, a simulate run and the preview:

1. Nothing comes from a skipped step.
2. A step with exits gives exactly one answer. A condition has two exits, Yes
   and No; a step may have more. Its lines at the exit it took are taken, its
   other lines are not.
3. Look at every step before X that ran. If one has exits and none of its
   lines to X was taken, X is skipped, also when another step leads to X.
4. Of the steps that are left, one is enough. X runs once, after every step
   before it has finished.
5. A failed step gives no answer, and what follows it does not run.

What this means, for a condition C with the steps A and B:

| Graph | Expected |
|---|---|
| C Yes to A, A to X | C says No: A and X are skipped |
| C Yes to D (a second condition), D Yes to X | X runs only when both say Yes; when C says No, D is not asked |
| C Yes to A, C No to B, A to X, B to X | X runs once, after A when C says Yes and after B when it says No |
| C Yes to A, A to D (a second condition), D No to X, C No to B, B to X | C says No: D is not asked, and X runs after B, whatever D would have said. C says Yes: X runs after D, when D says No |
| C Yes to X, D Yes to X | X runs only when both say Yes |
| C Yes to X, C No to X | X never runs, because one of the two lines always says no. The step is skipped with the reason `both_answers`, and the preview says "never run: Yes and No of one condition both lead here". Draw a step that should always run before the condition |
| A to X, B to X, A fails, B completes | X is skipped and the run ends failed |

**What changed.** Before this rule a live run looked only at the conditions
directly before a step, and asked a condition although the way to it was not
taken. The preview wanted every line to a step taken, so it left out each step
where two ways meet. A run differed from the drawing in both directions:

- Most affected automations did more than drawn: a step further behind a
  condition ran although the condition did not hold. They do less now.
- An automation that joins two conditions, as in the fourth row, could do less
  than drawn: a condition that should not have been asked held X back. X runs
  now.

A condition that was not asked decides nothing, in either direction. In a
model of both rules with 20,000 random graphs, 3,167 did less and 218 did
more, all 218 for this one cause. `TestStepsReached_PreviewSimulateAndLiveAgree`
keeps a bounded comparison with fixed seeds and fails when a step runs more
for any other reason.

A skipped step records the reason `branch_not_taken`, or `both_answers` for
the case above. A run that goes on after a pause reads what ran, what was
skipped and what a condition said from the stored steps, so the same rule
holds, and the changes it made before the pause still count towards its cap.
A preview does nothing, so no step fails in it.

### Preview and validate

Both take the draft in the body (`nodes`, `edges`) or, without one, the saved
draft; both read only and need `automations:write`.

- `POST /workflows/{id}/preview {"limit": 1..100}` runs the draft against the
  latest subjects of its trigger's kind (findings, or assets for
  `asset_discovered`; a scan trigger has none) **that the caller may read**,
  applies the trigger's filters, walks the graph in memory through the
  simulate evaluator and returns per-step counts, the sample ids and what it
  would send. Nothing is stored or sent. One call per 10 seconds per user
  (429 `RATE_LIMITED`); a limit above 100 is a 400. A call without a person
  (an API key) is refused: samples follow a person's scope.
- `POST /workflows/{id}/verify` returns `problems` (block publishing) and
  `warnings`: `UNSUPPORTED_TYPE`, graph codes (`GRAPH_CYCLE`,
  `GRAPH_UNREACHABLE`, `GRAPH_EDGE`), `TRIGGER_CONFIG_INVALID`,
  `CONDITION_INVALID`, `CONDITION_UNKNOWN_FIELD` (warning), `CONFIG_MISSING`,
  `INTEGRATION_MISSING` (not set, or not an integration of this organization),
  `OWNER_LACKS_PERMISSION` (the caller would own the automation once they
  publish it), `PLACEHOLDER_UNKNOWN` (warning: a notification step names a value
  that does not exist) and `NO_SIMULATION_SINCE_EDIT` (warning). Ten calls per 10
  seconds per user.

### The go-live gate

Risk classes (`pkg/domain/automation/risk.go`): low (tags), elevated
(status, assignment, tickets, notifications, AI triage), high (scans, and
any automation that lets automation-caused events start it). A version's
class is the highest of its steps.

| Highest risk | `POST /workflows/{id}/publish` needs |
|---|---|
| low | `automations:publish` and the permission of every step |
| elevated | the same, plus a recent re-authentication (403 `STEP_UP_REQUIRED`; `step_up_at` is stored on the version) |
| high | the same; when the organization asks for a second person (`settings.security.high_risk_second_approver`, Settings > Approvals, off by default; research note 549 OD-7) the version waits (`202`, `pending_approval`) until a second person with `automations:publish`, who re-authenticated and is not the publisher, approves it: `POST /workflows/{id}/versions/{versionId}/approve {"digest"}`. Off, it goes live at once after the publisher's re-verification (audited with its risk class) |

- A draft with blocking validate problems is refused (400 `WORKFLOW_INVALID`,
  the problems in `details.problems`).
- The approval binds the version's digest: a wrong digest, or a version a
  newer publish request replaced or a draft edit withdrew (`retired`: any
  edit that changes the digest, not a node move), is 409 `VERSION_CHANGED`; the
  publisher approving is 403 `SELF_APPROVAL`. On approval the version goes
  live and its publisher becomes the owner live runs act as.
- Rollback takes the same gate as the older version's class.
- Narrowing needs no step-up: pausing, switching to simulate.
- Audit: `workflow.published`, `workflow.publish_requested`,
  `workflow.version_approved`, `workflow.rolled_back`, `workflow.mode_changed`
  with the version, digest and risk class.

## Guardrails: no rule closes risk, and no run makes unlimited changes

- **Requests only.** No action writes false positive, accepted, resolved or
  duplicate. `update_status` may set only `confirmed` or `in_progress`
  (400 `AUTOMATION_STATUS_NOT_ALLOWED` on save; a stored node is refused at
  run time; validate reports `STATUS_NOT_ALLOWED`). `request_false_positive`
  (`closure_reason`, `justification`) and `request_risk_acceptance` (plus
  `expires_in_days`, 1-365) create a request through the approvals service on
  behalf of the run's owner, marked as an automation's (`ByAutomation`,
  activity `by_automation: true`). The approval policy never lets one person
  decide such a request (`approvalpolicy.Request.AutomationMade`, reason
  `automation_cannot_decide`), even when the organization's false-positive or
  acceptance level is `off`: the level lets a *person* decide alone, never a
  rule. The request actions are high risk, so going live needs a second
  publisher.
- **Change cap.** A live run makes at most `max_changes_per_run` changes (an
  action or notification step is one change; default 250, at most 1,000; set
  on the automation, pinned by the version; above 250 the automation is high
  risk). The step past the cap does not start: the run becomes `paused`
  (`pause_reason: blast_radius`) and `POST /workflow-runs/{id}/approve`
  (`automations:publish`) lets it continue past the cap, keeping the steps it
  finished; cancel ends it.
- Migration `automation_guardrails` switched off (and back to simulate) every
  automation whose draft or published version set another status
  (`disabled_reason = status_not_allowed`); nothing was deleted.

## One run per subject

An event starts **one run per matching subject**. A batch of new findings
(`finding_created`, from ingest) starts one run per finding that passes the
trigger filters. With 40 new critical findings, a "critical → ticket"
automation files 40 tickets. Before this, it started one run, for the first
finding of the batch, and the other 39 were silently dropped.

Every run records its subject (`automation_runs.subject_id`: the finding or
asset). Where the event has a stable identity, the run also gets an
idempotency key (`automation_runs.idempotency_key`, unique per automation), so
the same event never starts an automation twice:

| Trigger | Subject | Idempotency key |
|---|---|---|
| `finding_created` | the finding | `finding_created:<finding id>` |
| `finding_status_changed` | the finding | none (every change is an event) |
| `ai_triage_completed` / `_failed` | the finding | `<trigger>:<triage id>` |
| `scan_completed` | none | none (a scan run settles once) |
| `asset_discovered` | none (one run per ingest batch) | none |
| manual | the finding or asset named in the request | none |

## Limits

Runs are bounded **where they are created**, inside one transaction that
holds the automation's row lock. Events are not dropped silently:

| Limit | Value | Over it |
|---|---|---|
| Runs of one automation in the last hour | 200 | refused as throttled |
| Runs of one organization in the last hour | 5,000 | refused as throttled |
| Waiting or running runs of one automation | 100 | refused (`MAX_CONCURRENT_RUNS`) |
| Waiting or running runs of one organization | 500 | refused (`MAX_CONCURRENT_RUNS`) |

The first throttled refusal in an hour records one failed run whose message
starts with `THROTTLED:`, so the automation's run history shows that events
were dropped. The dispatcher stops asking for the rest of that batch.

**Execution.** At most 10 runs execute at once per organization and 50 in
total. Other runs wait for a free slot instead of failing. A run that has
waited 30 minutes fails with `not started: waited …`. Each step gets at most 30 seconds and a whole run 5 minutes. A
step that runs out fails with `step timed out`. A failed step never completes,
so the steps downstream of it are skipped (`unreachable due to workflow path`);
steps on other branches go on, and the run ends failed.

**After a restart.** Runs execute in memory. The `automation-run-reaper`
controller takes care of the runs a stopped server left; it runs on start and
every minute, on one replica. A run is taken by one server only, so it is safe
with several.

| The run | What happens |
| --- | --- |
| Running for 10 minutes, no action or notification step under way | Goes on from its last finished step. Finished steps are not run again. |
| Running for 10 minutes, an action or notification step under way | Fails. The step may or may not have taken effect and is not repeated. A person checks it and starts the automation again. |
| Interrupted a second time | Fails. |
| Never started, waiting 2 minutes or more | Is started. |
| Never started, older than 24 hours | Fails with `not started`. |

Open steps of a run that fails are failed with it. A paused run is not
touched.

## Loop guard

An automation step can cause the event that starts an automation. For
example, a status change is a `finding_status_changed` event, and a scan an
automation starts ends in a `scan_completed` event. Such an event carries its
cause: the run, the automation and the chain depth. A run started by a person
or by the platform has depth 0. An event caused by a run at depth *n* has
depth *n + 1*. The cause travels in the step's context for synchronous
producers, and in the scan run's context for a scan. An automation-caused
event:

- never starts the automation that caused it;
- starts another automation only when that automation allows it
  (`trigger_config.allow_automation_triggers: true`). This is off by default;
- starts nothing beyond depth 3;
- starts an automation at most once per subject in 10 minutes (the subject
  cooldown). AI-triage events always have the same cooldown.

An AI run an automation asked for keeps the cause while it waits and runs, so its
`ai_triage_completed` or `ai_triage_failed` event carries it. There another automation
needs `allow_automation_triggers` only when it asks the AI itself, and an automation that
asks the AI runs at most once in a chain. Automations together
ask about one finding at most 3 times a day
([automation-ai-step.md](../specs/automation-ai-step.md)).

Two automations that undo each other therefore stop after at most four
levels instead of looping. A refused start is logged with its reason
(`automation not started: loop guard`).

## Failing automations pause

When the latest 20 finished runs of an automation all failed, the platform
switches it off (`is_active = false`, audited as a deactivation with reason
`consecutive_failures`) and tells every administrator. They are told earlier, at the
first refused run, when a step is refused because of the owner; the automation's page
says why. Records of throttled
events are not counted. Someone must fix the automation and switch it on again.
Run statistics are written on the automation as it is stored when the run ends,
so a switch-off made while a run executed is not undone.

Code: `pkg/domain/automation/run_limits.go` (the values),
`internal/app/automation/loop_guard.go` (the loop guard),
`internal/infra/controller/automation_run_reaper.go` (the reaper),
`WorkflowRunRepository.CreateRunIfUnderLimit` (enforcement),
`WorkflowEventDispatcher.dispatchFindingsCreated`, and
`WorkflowExecutor.ExecuteAsyncWithTenant`.

## The console builder

The Automations page (`web/src/app/(dashboard)/(mobilization)/automations`)
edits the draft graph on a canvas (`web/src/features/workflows`). Below 900px
the canvas becomes a list of steps in run order and the run trace becomes
cards.

- **Palette and pickers** come only from `GET /workflows/catalog`; the web
  keeps no list of types. An entry whose permission the viewer lacks is
  listed disabled with that permission. A stored node of a type the catalog
  no longer lists shows as "Removed type: `<id>`", and
  `disabled_reason = uses_removed_type` is explained on the canvas and in the
  detail sheet. `update_status` offers only Confirmed and In progress; the
  request actions say that they create a request a person decides.
- **Simulate or live.** The header shows the mode, "Version N, published by X
  on date" and "Unpublished changes" (`draft_changed`). Simulate is one click
  (`PUT /workflows/{id}/mode`); live is reached only through publishing.
  "Before going live" lists the rule's risk class and what publishing needs
  (step-up for elevated, step-up and, when the organization asks for one, a second publisher for high), the latest
  validate result and the change cap. A step-up answer opens the shared
  re-authentication dialog and the publish is retried. A pending version shows
  who published it and an Approve button for another holder of
  `automations:publish` (the digest is sent with the approval); the publisher
  never gets the button. The versions dialog lists every version with rollback.
- **Preview** (`POST /workflows/{id}/preview`, 20, 50 or 100 subjects) puts
  in/out and skipped counts on the steps and lists what would be sent; a 429
  is explained. Without a preview, the counts of recorded simulate runs
  (`GET /workflows/{id}/trace`) are shown.
- **Validate** lists problems and warnings; one with a `node_key` selects that
  step. Known codes are translated; others show the API's message.
- **Run trace.** A row of Recent executions opens the run: per-step status,
  in/out and skipped counts, errors, the deliveries ("Never sent: simulate"
  in simulate) and "Kept until" from `retained_until`. A run paused at the
  change cap offers Continue (`POST /workflow-runs/{id}/approve`) and Cancel.

The page hides or disables each control by the permission it needs
(`automations:write` to edit, preview, validate and run by hand;
`automations:publish` to go live, approve, roll back, change the mode, switch
on or off, delete and continue a paused run). The API is the authority for
all of them.
