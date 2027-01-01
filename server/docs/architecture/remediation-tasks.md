# Remediation tasks

Design: [RFC-098](../rfcs/RFC-098-remediation-tasks.md). This page describes what is shipped and how it works.

## What it is

A remediation task groups the findings one fix closes and gives them one owner and one deadline. Its state is
derived from the findings; a person sets only the title, the owner, a tighter deadline, the campaign and the
manual states (on hold, canceled).

| Concept | Table | Notes |
|---|---|---|
| Action (what fixes it) | `remediation_actions` | one per key and tenant; a hand-made task gets `manual:<task id>` |
| Task (who, by when) | `remediation_tasks` | owner user and/or group, derived `state`, `deadline`, counters, `risk_points`, `version` |
| Membership | `remediation_task_members` | `primary` (one active task per finding) or `related`; history kept with `left_at` |
| Timeline | `remediation_task_events` | created, members added, updated, state changed |

## Flow

### Remediation groups: fix keys

A remediation group (RFC-015, "solution family") is the set of open findings that share one fix key in
`finding_remediation_keys` (one row per finding, `key_version` = `KeyAlgorithmVersion`, now 5). Groups are not
stored: they are a `GROUP BY` over that table. Suggestions build tasks from the keys; the group routes list and
mark-fix a group directly.

```mermaid
sequenceDiagram
  autonumber
  participant W as Writers: ingest, vulnmatch,<br/>manual create, licensepolicy
  participant KA as remediation.KeyApplier
  participant KR as FindingRemediationKeyRepository
  participant SG as SuggestionService.RunTenant
  actor U as Member
  participant H as RemediationGroupHandler
  participant GS as remediation.GroupService
  participant FS as finding bulk path
  W->>KA: ApplyBatch(created) or ApplyByFingerprints(re-sighted)
  KA->>KR: KeySources + SiblingKeySources (same package version)
  KA->>KA: ConsolidateUpgrades, DeriveKey per finding<br/>pentest = no key, boilerplate advice = no key
  KA->>KR: Upsert(key, title) or Delete (best effort, logged)
  SG->>KA: HasStaleKeys? then Backfill (500 per batch)
  U->>H: GET /api/v1/findings/remediation-groups (findings:read)
  H->>GS: ListGroups
  GS->>KR: ListGroups: WHERE frk.tenant_id = $1, source <> pentest,<br/>status not closed, data scope on f.asset_id
  U->>H: POST /api/v1/findings/remediation-groups/{key}/resolve (findings:write)
  H->>GS: ResolveGroup(status fix_applied only, note required)
  GS->>GS: findings:fix_apply held? else 403
  GS->>KR: OpenFindingIDs(key) in the caller's data scope
  GS->>GS: Guard.CheckBulk(size, approved)
  GS->>FS: BulkUpdateFindingsStatus WalkToFixApplied
  FS-->>U: updated, skipped, failed rows with reasons
```

- Key kinds (`DeriveKey`, `pkg/domain/remediation/group.go`): `rotate:secret:<fingerprint>` (same secret value),
  `upgrade:<ecosystem>:<name>:<target>` (one target per installed package version: the highest any open finding
  of that version needs, `ConsolidateUpgrades`), `sol:<source>:<sha256>` (only sentences that name a version or an
  advisory id; for `sast`, `iac`, `sarif`, `cspm` the rule id is part of the hash). A key never contains `/`.
- A CI scan opens no task for a secret (the new ones are told in one notice, RFC-051). A secret whose
  `rotate:secret:` task is unfinished (`open`, `in_progress`, `on_hold`, `verifying`) joins it.
- A group resolve never closes a finding (`ErrGroupResolveClosesNothing`); each finding is verified on its own.
- "A finding belongs to at most one remediation" is enforced on tasks, not on groups: a key is a grouping signal,
  the primary membership below is the claim.

### Claiming findings into a task

Every path that adds primary members (create, add members, accept a suggestion, query re-run and auto include)
claims through `claimFindingsInTx` (`internal/infra/postgres/remediation_claim.go`).

```mermaid
sequenceDiagram
  autonumber
  actor U as Member
  participant H as RemediationTaskHandler
  participant TS as remediation.TaskService
  participant DS as datascope.Enforcer
  participant R as RemediationTaskRepository
  participant DB as Postgres
  U->>H: POST /api/v1/remediation/tasks (findings:remediation:write, module remediation)
  H->>TS: CreateTask
  TS->>R: FindingStatuses WHERE tenant_id = $1
  TS->>DS: FilterFindings: any id outside scope or tenant = one 404
  TS->>TS: closed primary = 400, pentest primary = 400
  TS->>TS: checkOwner (active member, group in tenant), checkOwnerAccess (422)
  TS->>TS: checkCampaignChange (draft or active, writable)
  TS->>R: CreateTask(rec)
  R->>DB: BEGIN, lock move-source tasks in id order
  R->>DB: lock findings in id order (FOR UPDATE)
  R->>DB: classify: closed, taken by another active task, free
  alt taken and not resolved by skip or move
    R-->>TS: FindingsInOtherTaskError
    TS-->>U: 409 FINDINGS_IN_OTHER_TASK, details.conflicts
  else
    R->>DB: moved: end source membership left_reason moved, recompute source
    R->>DB: INSERT members, ux_remediation_task_members_primary decides races
    R->>DB: recompute state, deadline, counters, COMMIT
    TS->>TS: audit remediation_task.created, notifyNewOwner
    TS-->>U: 201 task
  end
```

### Task state

`DeriveState` (`pkg/domain/remediation/task.go`) runs on every recompute (in the changing transaction, and in the
`remediation-tasks` controller):

```mermaid
stateDiagram-v2
  [*] --> open
  open --> in_progress: InProgress + FixApplied > 0
  in_progress --> verifying: FixApplied > 0 and FixApplied >= Total - Closed
  verifying --> in_progress: a member leaves fix_applied while open
  in_progress --> done: Closed >= Total and Verified > 0
  verifying --> done: Closed >= Total and Verified > 0
  verifying --> closed_unverified: Closed >= Total and Verified = 0
  open --> on_hold: manual_state on_hold
  in_progress --> on_hold: manual_state on_hold
  verifying --> on_hold: manual_state on_hold
  on_hold --> open: resume, state derived again
  open --> canceled: manual_state canceled, members released
  in_progress --> canceled: manual_state canceled, members released
  open --> archived: emptied by a move or merge
  in_progress --> archived: emptied by a move or merge
  done --> [*]
  closed_unverified --> [*]
  canceled --> [*]
  archived --> [*]
```

Precedence in `DeriveState`: archived, then canceled, then on hold, then no members (`open`), then counts. A
reopened member of a `done` or `closed_unverified` task moves to a new `Regression: <title>` task at the next
recompute (below); the closed task keeps its state.

## State and deadline

- States: `open`, `in_progress`, `verifying`, `done`, `closed_unverified`, `on_hold`, `canceled`, `archived`
  (rules in RFC-098 §3). `done` needs every finding closed and at least one verified fixed: resolved with
  `closure_reason` `fixed` and `verification` `covered_scan`, `retest` or `security_review`.
- `deadline` is the earliest of the open findings' `sla_deadline`, the task's `manual_deadline` and its
  campaign's due date (end of that day, UTC), so a manual or campaign deadline only tightens.
- `risk_points` sums the open findings' weights (P0 8, P1 4, P2 2, P3 1; unclassified: critical 4, high 2,
  medium and low 1).
- Recompute runs in the transaction of every change (create, add members, update) and in the
  `remediation-tasks` controller every two minutes for tasks whose findings changed since `recomputed_at`
  (`StaleTasksForPlatform`, oldest first, 500 per pass). A state change is written to the timeline.
- Changes no person made are also in the audit log, with `system` as the actor (`ActorEmail: system`, the tenant
  set): a state change found by the background reconcile (`remediation_task.state_changed`, `trigger: reconcile`),
  the new task opened when a closed task's finding reopens (`remediation_task.regressed`, with `regression_of` and
  the finding count) and findings joining under an action's auto-join rule (`remediation_task.members_added`,
  `trigger: auto_join`, with the action and the count). A person's own change is audited where it is made, not again
  for the recompute it triggers.

## Membership rules

- Creating a task, adding primary members and accepting a suggestion claim their findings (RFC-098 §6.1,
  `claimFindingsInTx` in `remediation_claim.go`). A finding that is already the primary member of another
  active task refuses the request: `409` with `code: FINDINGS_IN_OTHER_TASK` and `details.conflicts`, one entry
  per finding (`finding_id`, `finding_title`, `task_id`, and `task_title`, `assignee_user_id`,
  `assignee_group_id` only when the caller can read that task, else null; `can_move`).
- The request resolves conflicts with `"conflicts": {"skip": true}` (leave them out) or
  `{"move": [ids], "move_reason": "..."}` (move those, skip the others). Moving needs write access to the
  holding task (visible, no finding outside the caller's scope; else `403`), ends the old membership with
  `left_reason = 'moved'`, keeps the SLA, writes timeline entries on both tasks, recomputes (and, when emptied,
  archives) the source, tells both trackers and writes one `remediation_task.findings_moved` audit row per source
  task. Of two concurrent claims of one finding exactly one wins; the other answers `409`.
- Closed findings never join as primary members; another tenant's finding, a missing one and one outside the
  caller's scope answer the same `404`.
- Canceling a task (a reason is required) releases its findings (`left_reason = canceled`), so they may join
  another task. Terminal tasks (`done`, `closed_unverified`, `canceled`, `archived`) take no edits and no new
  members.
- Every join and leave writes a `remediation_task_changed` activity on the finding.

## API

In the members list, `asset_findings` is how many of the task's findings are on the same asset, on every page and for
this reader.

| Route | Gate |
|---|---|
| `GET /api/v1/remediation/tasks` | `findings:remediation:read` |
| `POST /api/v1/remediation/tasks` | `findings:remediation:write` |
| `POST /api/v1/remediation/tasks/bulk` | `findings:remediation:write` |
| `GET /api/v1/remediation/tasks/{task_id}` | `findings:remediation:read` |
| `PATCH /api/v1/remediation/tasks/{task_id}` | `findings:remediation:write` |
| `GET /api/v1/remediation/tasks/{task_id}/members` | `findings:remediation:read` + `findings:read` |
| `POST /api/v1/remediation/tasks/{task_id}/members` | `findings:remediation:write` |
| `GET /api/v1/remediation/tasks/{task_id}/timeline` | `findings:remediation:read` |
| `POST /api/v1/remediation/tasks/{task_id}/resolve` | `findings:remediation:read` + `findings:fix_apply`; without `findings:remediation:write` only the assignee or a member of its team |
| `POST /api/v1/remediation/tasks/{task_id}/exception`, `.../exception/preview` | `findings:remediation:write` + `findings:write` or `findings:request` |
| `GET /api/v1/remediation/tasks/{task_id}/owner-candidates`, `GET /api/v1/remediation/tasks/owner-candidates?finding_ids=` | `findings:remediation:write` (the second also `findings:read`), query rate limit |
| `POST /api/v1/remediation/tasks/query/preview`, `POST /api/v1/remediation/tasks/query` | `findings:remediation:write` + `findings:read`, query rate limit |
| `GET /api/v1/remediation/tasks/{task_id}/query` | `findings:remediation:read` |
| `POST /api/v1/remediation/tasks/{task_id}/query/{run,preview}` | `findings:remediation:write` + `findings:read`, query rate limit |
| `POST /api/v1/remediation/tasks/{task_id}/query/auto` | `findings:remediation:write` |

All routes are in the `remediation` module. `assignee=me` lists tasks assigned to the caller or to one of their
groups. Every change carries the task's `version`; a missing one answers `400`, a stale one `409`. The check runs
inside the transaction that reads or changes the task, under a lock on the task row: edit, add members, move, merge,
split, mark fixed (the open findings it claims are the ones at that version), exception requests (a preview may omit
it), query re-run and pause/resume of auto include (`POST .../query/run` and `.../query/auto` take a JSON body with
`version`). Only the platform's own background work (reconcile, auto include, auto-join) runs without one.

The list's views (`view=decide|doing|done`), urgency order with its reason (`why_urgent`), filters, search by place
and the bulk change are specified in [the remediation list](../specs/remediation-list.md).

## Where a task is (`place`)

`GET /remediation/tasks`, `GET /remediation/tasks/{task_id}` and the MCP tools `list_tasks` and `get_task` give each
task a `place`, so tasks with the same title can be told apart. It is read at request time (nothing is stored), one
query for the whole page, over the task's primary findings the reader may see (data scope and pentest membership).

| Field | Value |
|---|---|
| `asset_name` | the asset of the first finding (earliest SLA date) |
| `assets`, `files` | how many assets and files those findings are on |
| `file_path`, `line` | only when `assets` and `files` are 1; the path goes through the secret masking, on one line, cut at 400 characters |
| `sample_key` | only `true`, when every one of those findings looks like a sample key. It is a hint: it changes no status, date or grouping |

`place` needs `findings:read` as well as `findings:remediation:read`; without it the field is absent. It is not part
of search, sorting, notices, e-mail, tickets or webhooks.

## Data scope

A restricted member sees a task through its findings in their scope: counters, deadline and risk are over those
findings and `hidden_members` counts the others. A task with none of their findings is `404`. They may change a
task only when it has no member outside their scope, primary or related (`hidden_members` shows the primary ones
only), and every finding they name must be in their scope. The `finding_id` list filter applies the same scope: for a
finding outside it the list is empty.

The timeline is scoped the same way: an entry that names another task (a move, split or regression) loses that task's
id, title and the move reason when the reader has no finding of it in their scope, and carries
`other_task_hidden: true`; counts stay.

The pentest member rule of the findings list applies on top of the asset scope, also to a full-data caller who has
no asset scope: a pentest finding is a visible member only for the members of its campaign, and a draft or in-review
one never for the campaign's client role. Members, counters, `hidden_members` and the task list read through it
(an administrator sees every pentest finding). A pentest finding is fixed through its pentest campaign, so it cannot
be the primary member of a task (`400`). The same rule decides which remediation campaigns a restricted person sees
through their tasks and which they may change.

### Task owner access

The owner of a live task (the user, or an active, unexpired member of the owner team) is accountable for its
findings, so they can open exactly those findings whatever their scope: the finding and a minimal asset card, its
comments and activity, never the asset's other findings, and never a finding on a private program asset hidden from
them or a pentest finding outside their campaigns. The relation is computed on each request and stores nothing: it
ends when the owner changes, a finding leaves the task, the task closes (done, closed unverified, canceled,
archived), or the team membership ends, expires or is suspended.

What they may do on such a finding is the fix workflow: comment, start work, go back to confirmed, claim the fix,
add a manual evidence note and request a proof-of-fix or retest (each still needs its own permission). The
task's "Mark fixed" therefore claims every open finding for the owner without the finding being assigned to them
or the asset being theirs, which used to refuse each one as `not_fix_owner`. A false positive, an accepted risk,
a resolve, severity or classification edits, assigning, approvals, tickets and delete need the finding in the
owner's own scope: the status menu shows those moves blocked with the reason `not_in_scope`. Each status move
made only through the relation is audited as `remediation_task.owner_moved_finding`. Two partial indexes on live
tasks (`idx_remediation_tasks_live_owner_user`, `..._group`) make the lookup an index probe.

## Owner access

A task owner has to be able to open the findings they are asked to fix. The owner picker calls the
owner-candidates endpoint (for an existing task, or with `finding_ids` for a task not created yet) and shows,
per person or team, how many of the task's open findings (on how many assets) the candidate cannot see: counts
only, never titles; for a team, how many members lack access. People and teams with full access come first. The
count is computed against each candidate's own data scope (their scope rows and the finding-assignee
exception), so it stays right whatever extra ways to see a finding exist. The answer is limited to 20 entries,
the task must be one the caller may change (a task with findings hidden from the caller is `403`), finding ids
of the new-task form must be in the caller's scope (one `404` otherwise), and the call has the per-user query
rate limit.

Naming an owner who cannot see some of the open findings, when creating a task, changing its owner, adding
primary findings to it, or splitting findings off to a new owner, is refused with `422` unless the caller holds
`findings:assign` and sends `confirm_owner_access: true`. The refusal carries the counts
(`OWNER_NEEDS_ACCESS` without the permission, `OWNER_ACCESS_CONFIRMATION_REQUIRED` without the confirmation).
An accepted case writes `remediation_task.owner_access_extended` with the counts and the owner. An owner who is
not changed is not judged again on an unrelated edit. In the console, a candidate with missing access shows "Needs
access to N findings on M assets"; a viewer without `findings:assign` cannot pick them and gets "Request access",
which leaves an internal comment on a finding of the task and grants nothing; a viewer with it sees the consent
line and must tick it before saving. The picker is in the create, edit, split, add-findings and accept-suggestion
dialogs. Without the right to read the member and team lists it offers the owner candidates, searched as the person
types. Candidates carry names; e-mail, and a search by e-mail, need `team:members:read`, and without it the search
needs two characters. A person who may not report a fix is listed last as "view only".

## Suggestions

The generator only proposes; nothing is created until a person accepts.

- **Candidates:** open, non-pentest findings with a remediation key (`finding_remediation_keys`), not
  [branch-only](branch-only-findings.md), not the primary member of an active task and not excluded for that key (`remediation_key_exclusions`).
- **Owner:** the asset's first primary user owner (an active member) and first primary group owner
  (`asset_owners`); none = the default queue.
- **Kinds:** a key with no action → one `new_group` suggestion with a partition per owner (at least two
  findings unless one is P0 or in KEV); a key with an action → per owner, `join` into that owner's live task or
  `task_route` for a new task.
- **Rank:** risk points, then findings, then the earliest SLA deadline. Confidence: 1.0 for `upgrade` and
  `rotate` keys, 0.7 for `sol` (solution text) keys.
- **Lifecycle:** `proposed`, `snoozed` (wakes at its date), `dismissed` (reason required; proposed again only
  when findings grow by half or by ten, risk doubles or a finding becomes P0/KEV), `expired` (the run no longer
  produces it), `accepted`.
- **Noise:** at most 50 new suggestions shown per tenant per 24 hours (the rest wait, `queued` in the list and
  stats); one `remediation_suggestions_digest` notification per tenant per day when new ones were shown.
- **Runs:** the `remediation-suggestions` controller every 15 minutes (tenants with the remediation module on),
  and `POST /api/v1/remediation/suggestions/run` (once a minute per tenant). One run = one transaction under a
  per-tenant advisory lock.

| Route | Gate |
|---|---|
| `GET /api/v1/remediation/suggestions`, `/stats`, `/{id}` | `findings:remediation:read` |
| `GET /api/v1/remediation/suggestions/{id}/members` | `findings:remediation:read` + `findings:read` |
| `POST /run`, `PATCH /{id}` (snooze), `POST /{id}/reject`, `POST /{id}/reopen` | `findings:remediation:write` |

A restricted member sees a suggestion through its in-scope findings only (no ids of the others,
`hidden_members` counts them) and may not decide on one with hidden findings.

## Accepting suggestions

- `POST /api/v1/remediation/suggestions/{id}/approve` (`findings:remediation:write`), at the suggestion's
  `version`: `new_group` creates the action (`origin = suggestion`) and one task per partition owner;
  `task_route` creates a task under the existing action; `join` adds the findings to the target task (the caller
  must see all of that task's findings). Edits: `title`, `exclude_finding_ids` (remembered in
  `remediation_key_exclusions`), `owners` per partition index, `deadline`, `auto_join`.
- Asset owners without `findings:remediation:write` reach the same route with `findings:remediation:read` and
  accept as the owner (`AcceptInput.AsOwner`, `owner_accept.go`): only a `join` into a task assigned to them or
  to one of their groups, or a `task_route` whose every partition owner is them or one of their groups; only as
  it is (no title, removed findings, owners, deadline or auto-join, since removed findings are remembered for
  everyone); every finding in their data scope (no hidden members) and on an asset they own as primary or
  secondary owner, directly or through a group (`asset_owners`, joined through `assets.tenant_id`). A new fix
  (`new_group`) stays with `findings:remediation:write`. The audit event carries `as_owner`. Owning an asset is
  not a scope grant: the data scope check applies on top.
- Findings that closed since the suggestion are left out and returned in `dropped`; findings another active task
  took since answer `409 FINDINGS_IN_OTHER_TASK` unless `conflicts` skips them (returned in `skipped`) or moves
  them (counted in `moved`); with none left the accept answers 400.
- `POST /api/v1/remediation/suggestions/approve` accepts up to 50 suggestions (5000 findings) as they are, each
  on its own.
- Auto-join (`remediation_actions.auto_join`, `PATCH /api/v1/remediation/actions/{id}`): exact keys only
  (`upgrade`, `rotate`); needs a caller with no data-scope restriction. Each generator run first adds new
  findings of such a key to the owner's `open` or `in_progress` task (join source `auto_join`, at most 200 per
  action per day); a `verifying`, held or closed task gets a `join` suggestion instead. It never changes a
  finding's status.

## Moves, split, merge, detach

| Route | Gate | Does |
|---|---|---|
| `POST /api/v1/remediation/moves/preview` | `findings:remediation:write` | the warnings of a move, nothing changes |
| `POST /api/v1/remediation/moves` | `findings:remediation:write` | moves findings (`confirm` for warnings; no target = detach) |
| `POST /api/v1/remediation/tasks/{task_id}/splits` | `findings:remediation:write` | new task of the same fix from some findings |
| `POST /api/v1/remediation/tasks/{task_id}/merges` | `findings:remediation:write` | moves all findings of same-fix tasks here |

- Refused: another tenant (404), a terminal task on either side, a task with findings outside the caller's
  scope, a finding outside it. Warned (409 `MOVE_NEEDS_CONFIRMATION` until `confirm`): different fix, different
  owner, target or source verifying, emptying the source.
- One transaction: both tasks locked in id order at the caller's versions, findings locked in id order, both
  sides recomputed; an emptied source is archived with a note naming the target; one timeline entry per task and
  a `remediation_task_changed` entry on every finding (left and joined). Findings not in the source are skipped
  and reported. A detach records `remediation_key_exclusions` (reason `detached`) for the source's key.
- Undo = the reverse move with the versions the response returns.
- Tracker comments: after the move is stored, `TaskService` calls `TaskMoveNotifier.TaskMembersMoved` (set with
  `SetMoveNotifier`; `internal/app/remediation/move_notify.go`) once per move, split, detach and once per merge
  source, with a `TaskMoveEvent`. `Comments()` (`pkg/domain/remediation/move.go`) words one comment per task
  touched from counts and task titles only. `jira.TaskMoveCommenter` (`internal/app/jira/task_move_comments.go`,
  wired in `internal/server/services.go`) posts each comment on the task's own active issue of the caller's tenant,
  in the background (30 s for one move), and logs a failure; the move never waits for or fails on the tracker.
  Each comment names the other task, and a task's title is often a finding's title, so the outbound gate runs once
  per move over the current members of both tasks and the findings taken out (`LeftIDs`: a detached one is in
  neither). When the gate refuses, no comment goes on either issue; the same when a member list or a finding cannot
  be read, or there is nothing to check (fail closed). A task without an issue, or with an unlinked or deleted one, gets
  nothing.

## Notices to task owners

In-app notices (`internal/app/remediation/task_notify.go`, wired with `TaskService.SetNotifier` in
`internal/server/services.go`), type `remediation_task`, best effort (a failure is logged):

- `CreateTask` and an owner change in `UpdateTask`: "A remediation task was assigned to you" to the owner user
  (not when they are the actor) and to the owner group.
- Every stored move, split, detach and merge source (`notifyMove`): "Findings left your remediation task" to the
  source owners and "Findings joined your remediation task" to the target owners, with counts and task titles.
- Auto include additions and suspensions (Tasks from a query, below).
- Accepting suggestions (one or many at once): each owner of the new tasks, a person or a member of the owner team,
  gets one notice per request: the task when it is one, a count and a link to their tasks
  (`/remediation/tasks?view=mine`) when several. The e-mail about own work goes with it.
- A regression task opened by the background recompute (Mark fixed and regressions, below): its owners, who are the
  owners of the closed task, are told that fixed findings came back, one notice per person per run.

The last two go to nobody about their own act and count only tasks that person can read (`OwnerReaders`).

A notice names the task and counts, never a finding title; the inbox and the live push show it only to members who
can read at least one finding of the task (`notificationScopeCond`): in their data scope, and a pentest finding only
as a member of its campaign (owners and administrators are not narrowed by the campaign). The tracker comments
(`SetMoveNotifier`, above) are separate.

## Mark fixed and regressions

- `POST /api/v1/remediation/tasks/{task_id}/resolve` (`findings:remediation:read` + `findings:fix_apply`), body
  `version`, `note`: each open finding of the task that is confirmed or in progress goes to `fix_applied` through
  the finding bulk path (a proof-of-fix re-check is queued per finding). Somebody without
  `findings:remediation:write` may do this only as the task's assignee or a current member of its team; the check is
  made again by the statement that changes the findings, so a hand-over in between leaves them unchanged. An API key
  never counts as the assignee. A finding that is still **new is not reported and not confirmed**: the answer counts
  them (`waiting_confirmation`) and names who can confirm them. The MCP tool `report_fix` follows the same rule.
  Nothing closes: each finding closes on its own evidence.
- The task answers `can_mark_fixed`, and the console shows "Mark as fixed" only then.
- **Giving the work confirms it, if asked:** creating, assigning, adding findings, splitting and accepting a
  suggestion take `confirm_new: true` ("Confirm them too, so work can start"). It needs `findings:status`, else the
  whole request is `403` and nothing is given. New findings are confirmed in the name of the person who gave the
  work. The console offers it only to somebody with that right and never ticks it in advance.
- A finding of a `done` or `closed_unverified` task that reopens is moved, at the next recompute, into a new
  task `Regression: <title>` (one prefix however often it happens) with the same fix, owner, campaign and manual deadline and `regression_of` set;
  the closed task keeps its state (`regressed` timeline entry) and its history.

## Exception on a task (group exception)

"No maintenance window until 1 December" is one decision about the task's open findings (RFC-111 §7,
`internal/app/remediation/exception.go`, `internal/app/finding/approval_batch.go`,
`internal/infra/postgres/approval_batch_repository.go`):

- `POST /api/v1/remediation/tasks/{task_id}/exception/preview` and `POST .../exception`
  (`findings:remediation:write` + `findings:write`; every finding of the task in the caller's scope, as for any
  change of the task), body `requested_status` (`accepted` or `false_positive`), `closure_reason`,
  `justification` (the note), `expires_at` (accepted), `approved` (over the bulk ceiling). At most 500 open
  findings; one pending exception per task (409).
- The preview lists each open finding with its tier and end; findings that cannot make the move or already
  have a pending request are left out with the reason. The exception takes the **highest member tier** under
  the organization's levels (Settings > Approvals), the union of the members' exclusions (the owners of any
  member's asset) and only approvers eligible for every member. When the levels let the requester decide
  **every** member alone (a person's session with `findings:approve`, no member on an asset they own, never
  automation or an AI agent), the preview says `decided_alone` with tier `single`, and the request applies at
  once: the batch is recorded approved by its requester and each member is a single-person decision
  (`single_person`, in the decided-alone digest and second look). The levels are judged again under the
  batch lock; a member that now needs a second person cancels that batch and requests the group again for a
  second person. One member that needs a second person makes the whole group wait for one (research note
  549 F22). Each member's acceptance ends at the requested end or **its own cap** when
  shorter (`shortened`).
- The request is one `approval_batches` row plus one pending finding request per member (`batch_id`), in one
  transaction; audit `remediation_task.exception_requested`; the eligible approvers are told in-app.
- Decided once under `/api/v1/approvals/batches`: list and read (`findings:read`, every member in scope),
  `POST /{id}/approve` and `/reject` (`findings:approve`), `/cancel` (the requester, `findings:write`). The
  policy is evaluated again at decision time; the last required approval applies every member (each with its
  own end, cut to its cap now if that is shorter) in one transaction; a member whose finding moved meanwhile is
  canceled, the others still apply. A member request cannot be decided alone (409 `BATCH_MEMBER`). Pending
  exceptions expire at their decision deadline with the hourly job.
- Afterwards each member is an ordinary decision: its own expiry and material-change check. Findings that join
  the task later are not covered.
- Console: the task page offers **Request exception** (with `findings:remediation:write` and `findings:write`
  on an open task whose findings are all visible). The dialog takes the status, the reason code of that status,
  the note (at least the preview's `min_note_length`) and, for an accepted risk, the end (within a year), and
  previews the group as the choices change: the tier and why, who may approve, and every finding with its tier,
  its end ("shortened to its limit" when its cap is earlier) or why it is left out. When it covers no
  finding, no approval is named. While an exception is
  pending, the task page shows it (tier, approvals so far, member count, deadline) with a link to the inbox
  instead of the action. The approvals inbox (`/findings/approvals`) has a **Group exceptions** view: one row
  per exception (task, status, tier and approvals, member count, deadline) and a side panel with the members,
  Approve / Reject (reason required) / Cancel (the requester), handled like a single approval (the remaining
  approvals, the refusal reason, re-authentication). A member request in the findings view links to its group
  instead of offering its own Approve / Reject. Strings are in the `findingApprovals` dictionary (en, vi).

## Console

| Page | Shows |
|---|---|
| `/remediation` Fix plan | open tasks ranked by risk removed (`GET /remediation/tasks?sort=risk`, paged on the server) in one table: rank and task, findings, risk removed, running total (a share of the list's risk only when the whole list is on the page), state, owner, deadline, progress; search, State and Campaign filters, sort by risk or deadline; Open tasks, Overdue and My tasks tiles filter the table. New-fix suggestions stay in the Suggestions tab (its count is on the tab) |
| `/remediation/suggestions` | the inbox: cards with the fix, reach, risk parts, proposed owners and "Why?" (key, algorithm, fix steps); accept, edit then accept, dismiss with a reason (undo), snooze 7 days (undo), bulk accept; keyboard j/k, a, e, d, s, x, ? |
| `/remediation/tasks` | views (all open, mine, verifying, on hold, closed, all), search and sort; a server-paged table or a board by state where only "on hold" moves by drag; each row says where the task is (`place`) |
| `/remediation/tasks/{id}` | header (state, deadline and its source, owner, risk left, where it is), the description (four lines, then "Show more"; edited with the task's other fields), fix steps with the command to copy, progress, findings grouped by asset in a windowed list that loads as it scrolls, select and Move to… (palette with the server's compatibility warnings) or drag onto a task of the same fix, Split, Mark fixed, Request exception (or the pending exception), hold/resume/cancel, timeline; every move offers Undo |
| `/remediation/campaigns` | the campaigns: programs of tasks (remediation-campaigns.md) |

Status work inside a task (web only; no API change). Each primary finding row has the finding's own status menu
(`StatusSelect`: the moves come from `GET /findings/{id}/transitions` for the caller, blocked ones disabled with the
reason) driven by the same triage rules as the finding drawer: a claim or resolve opens its note/evidence dialog,
false positive and accepted risk become approval requests, and a write carries the finding's `row_version` as
`If-Match` (read from `GET /findings/{id}` when the row is first pointed at or focused; a stale version reloads the
finding). Clicking a row opens the finding in the shared finding drawer with `?finding={id}` on the task URL (opening
pushes history, moving inside replaces it, so Back closes the drawer), "n of N" with previous/next, and `j`/`k` through
the list (also with the drawer closed, `Enter` opens the highlighted row). After Start or a fix claim the drawer moves
to the next finding in `new`, `confirmed` or `in_progress` unless the person turned that off (kept in the browser
only). The drawer's "Open full details" and the finding page carry `?from=task:{id}`, which shows
"Remediation tasks > {task}" above the finding page.

Strings are in the `remediationHub` dictionary (en, vi). Write actions show only with
`findings:remediation:write` (Mark fixed also `findings:fix_apply`); the API stays the authority. A member with only
`findings:remediation:read` sees "Accept as owner" (and the `a` key) on `join` and `task_route` suggestions, and
nothing else; the API decides whether they own the task and the assets.

## Tasks from a query

Design: RFC-098 §13. The flow:

```
query text --(caller: tenant, user, admin flag, permissions from the request)--> query.Service.MatchFindings
   plan (pkg/querylang: tenant, data scope, pentest member rule, mandatory exclusions)
   + task rules (pgsql.MatchOptions: closed and pentest findings out; unclaimed only for re-run and auto)
   --> QueryExecutor.Match (READ ONLY, 5 s, work_mem cap): count + first 1000 ids
preview: PrimaryHolders (conflicts, shown per the caller's read/write on the holding task) + QueryPreviewStats
create:  CreateTask (members join with source "query", remediation_task_queries row in the same transaction)
re-run / auto: ClaimQueryFindings (lock task, lock findings in id order, keep only free open findings,
         trim to the cap, insert ON CONFLICT DO NOTHING: the primary unique index settles races)
```

The auto include worker (`RemediationTaskQueryController`, every 5 minutes, each task at most every 15)
resolves the stored owner outside a request (active membership, role, permissions) and suspends the task
with a reason instead of running when the owner is gone or lacks `findings:read` +
`findings:remediation:write`, when the task closed, or when the query no longer compiles. Additions and
suspensions are audited (`remediation_task.query_auto_added`, `.query_auto_state_changed`) and the owner gets
an in-app notification (type `remediation_task`).

Console: `CreateTaskFromQueryDialog` (Tasks: "New task from query"; Findings toolbar: "Task from filters",
which converts the list's query string through `POST /api/v1/query/from-filters` and names the params it
could not carry over), with `QueryBox` (field and value completion from `GET /api/v1/query/schema`, live
check through `POST /api/v1/query/explain`), `QueryPreviewPanel` and the shared `ClaimConflictStep` (skip by
default, move with a reason). The task page shows `TaskQueryPanel`: the stored query as plain text, the mode,
the auto state with the suspension reason, pause / resume, and "Re-run query" (adds only after the
confirmation dialog). Strings: the `remediationQuery` dictionary (en, vi).

## Shipped and planned

Shipped: everything above; the solution families page is removed (the Suggestions tab replaces it). The finding
drawer and the finding page show a "Tracked in task" band (`FindingTaskBand`): the task the finding belongs to,
its state and its deadline, linked to the task detail. It reads `GET /remediation/tasks?finding_id=` so the API
data scope applies, and it renders nothing without `findings:remediation:read` or when the finding is in no task.
My Work (`/my-work`) has a Tasks tab (`?tab=tasks`, `MyTasksQueue`) for members with `findings:remediation:read`:
the open, in-progress, verifying and on-hold tasks assigned to the caller or to one of their groups
(`assignee=me`), earliest deadline first, with "View all tasks" opening the Tasks "mine" view. The page's strings
are in the `myWork` dictionary (en, vi).

## Key files

- `server/migrations/*_remediation_tasks.up.sql`, `*_remediation_task_activity_type*.sql` (finding activity type)
- `server/pkg/domain/remediation/task.go`, `task_repository.go`
- `server/internal/infra/postgres/remediation_task_repository.go`, `remediation_claim.go` (claim conflicts)
- The list: `server/pkg/domain/remediation/list.go`, `server/internal/infra/postgres/remediation_task_urgency.go`,
  `server/internal/app/remediation/tasks_bulk.go`, `server/internal/infra/http/handler/remediation_task_list.go`,
  `server/tests/integration/remediation_list_test.go`, `remediation_bulk_test.go`, `remediation_list_perf_test.go`
- `server/pkg/domain/remediation/claim.go`, `server/internal/app/remediation/claims.go`
- `server/internal/app/remediation/tasks.go`, `owner_access.go` (owner candidates and the owner access rule),
  `server/internal/infra/postgres/remediation_owner_access_repository.go`,
  `server/internal/infra/http/handler/remediation_task_owner_handler.go`
- `server/internal/infra/http/handler/remediation_task_handler.go`, `routes/remediation.go`
- `server/internal/infra/controller/remediation_tasks.go`
- `server/migrations/*_remediation_suggestions.up.sql`
- `server/pkg/domain/remediation/suggestion.go` (generator rules), `server/internal/app/remediation/suggestions.go`,
  `server/internal/infra/postgres/remediation_suggestion_repository.go`,
  `server/internal/infra/http/handler/remediation_suggestion_handler.go`,
  `server/internal/infra/controller/remediation_suggestions.go`
- `server/tests/integration/remediation_tasks_test.go`, `remediation_suggestions_test.go`, `remediation_claim_test.go`
- Tasks from a query: `server/migrations/*_remediation_task_queries.*.sql`, `server/pkg/domain/remediation/task_query.go`,
  `server/internal/app/remediation/query_tasks.go`, `server/internal/app/query/match.go`, `server/pkg/querylang/pgsql/match.go`,
  `server/internal/infra/postgres/remediation_task_query_repository.go`,
  `server/internal/infra/http/handler/remediation_task_query_handler.go`, `query_from_filters_handler.go`,
  `server/internal/infra/controller/remediation_task_query.go`, `server/tests/integration/remediation_task_query_test.go`
