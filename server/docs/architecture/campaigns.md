# Campaigns: kinds and types

A campaign is a bounded piece of work with a goal, over a defined part of the
estate, done by named people. It links work and records an outcome. Work that
runs on without a goal or an end (scan schedules, coverage, SLA rules, alert
rules) is configuration, not a campaign.

## Kinds

The kind says what a campaign produces and owns. Each kind keeps its own
table and rules; the platform reads them as one list.

| Kind | Produces | Owns | Table |
|---|---|---|---|
| Test | findings, evidence, a report, retests | the findings it writes (`findings.pentest_campaign_id`) | `pentest_campaigns` |
| Fix | fixed assets, a burn-down | fix tasks, never findings (`remediation_tasks.campaign_id`) | `remediation_campaigns` |

A campaign never copies a finding: findings stay in the one findings store,
fix status stays on the finding, exceptions and retests stay per finding.

## Types

A type is a name inside a kind. Today it is stored, shown on the campaign
page and in the list, and used as a filter; the catalog's stage labels,
report template and sign-off roles are not read by any code, and a type
applies no defaults of its own. Checklists start from the campaign's
targets (what is tested), not from its type. Types are data: the key is stored in the `type`
column of the kind's table and is never renamed (contract v1). The catalog
is `server/pkg/domain/campaign`; an extension adds its own types with
`campaign.Register`, so the database checks only the key's shape
(`^[a-z][a-z0-9_]{0,31}$`), and the application checks the key against the
catalog and the kind on create. The type is set at create and does not change.

| Kind | Type keys | Default |
|---|---|---|
| Test | `pentest`, `red_team`, `bug_bounty`, `vuln_assessment`, `cloud_review`, `third_party`, `due_diligence`, `automated` | `pentest` |
| Fix | `fix`, `emergency` | `fix` |

Rows created before the column existed read as the kind's default.

The new campaign dialog offers only the types that are expected to change what
the platform does: for Test, `pentest`, `red_team`, `vuln_assessment` and
`cloud_review`; for Fix, `fix` and `emergency`. The other keys stay valid in
the API and on existing campaigns, and in the list filter; they are not
offered for new campaigns. The dialog asks what is tested (the organization's
own target list) and sends it as `targets`, so the campaign starts with the
default checklists of those targets; with no target it starts with none. A
copy of a campaign keeps its type and does not need a client name.

## Stages

One stage bar for every kind. Each kind maps its stored status to a stage
(`campaign.TestStage`, `campaign.FixStage`); the stored statuses and their
API values do not change.

| Stage | Test status | Fix status |
|---|---|---|
| Plan | `planning` | `draft` |
| Work (Test / Fix) | `in_progress` | `active` |
| Report | `reporting` | |
| Follow up | `completed` | |
| Closed | `archived` | `completed` |
| On hold | `on_hold` | |
| Cancelled | `canceled` | `canceled` |

## API

- `POST /api/v1/pentest/campaigns` takes an optional `type` (a Test type;
  omitted: `pentest`); responses carry `type`.
- `POST /api/v1/remediation/campaigns` takes an optional `type` (`fix` or
  `emergency`; omitted: `fix`); responses carry `type`.
- A key that is not a type of the kind is refused with 400.
- `GET /api/v1/campaigns` lists campaigns of every kind, newest first
  (handler `campaigns_handler.go`). Filters: `kind` (`test`, `fix`), `type`
  and `stage` (comma-separated), `search`; without `stage`, open campaigns
  (not closed or cancelled). Each item has `kind`, `id`, `type`, `name`,
  `status`, `stage`, `start_date`, `end_date` (a Fix campaign's due date),
  `lead_id`, `lead_name`, `progress`, `open_items` (Fix: live tasks),
  `my_role` (Test: the caller's team role); `kinds` lists the kinds the
  caller may see.
- `GET /api/v1/campaigns/{id}` answers `kind`, `id` and `name` of a campaign the
  caller may read (handler `campaigns_resolve.go`): Test needs the permission,
  the pentest module and the team (administrators: every campaign), Fix the
  permission, the remediation module and the data scope. An unknown id, another
  organization's id, a campaign the caller is not on, a kind the caller may
  not read and a disabled module all answer the same 404 with the same body.
  The route needs either kind's read permission (403 for every id with
  neither). The page `/campaigns/<id>` uses it to open the page of the kind.

## Jobs

A job is work of a campaign that is not a fix task: testing a host, reviewing
a design, collecting evidence. A job belongs to exactly one campaign, Test or
Fix, and has at most one assignee, a person or a group. Tables:
`campaign_work_items`, `campaign_work_item_findings` and
`campaign_work_item_events` (the history).

| State | Moves to |
|---|---|
| `open` | `in_progress`, `done`, `canceled` |
| `in_progress` | `open`, `done`, `canceled` |
| `done` | `in_progress` |
| `canceled` | `open` |

- `done` needs a result: `full`, `partial` or `not_possible`; the last two need
  a conclusion. Cancel needs a reason. Reopening clears the current result; the
  history keeps it. Finishing a job changes no finding.
- Every change carries the job's `version`; a stale one answers 409.
- A due date is a UTC day. One after the campaign's end is a warning.
- Limits: title 200 characters, texts 10,000, 200 findings per job, 10,000 jobs
  per campaign, 200 jobs per create.
- A campaign that has any job cannot be deleted (409); cancel it instead.
- When a member is offboarded, their unfinished jobs are left without an
  assignee.

### Who may do what

| | Test campaign | Fix campaign |
|---|---|---|
| Read | lead, tester, reviewer, observer; administrators. A client role sees nothing | `findings:remediation:read`; a person limited by data scope sees only the jobs of themselves and their groups |
| Add, assign, due date, cancel | lead; a tester or reviewer adds jobs for themselves | someone who may edit the campaign and has `findings:remediation:write` |
| Start, finish, reopen | assignee, member of the assignee group, lead | assignee, member of the assignee group, editor |

An assignee must already be able to do the work: a Test campaign takes people
and groups already on its team (never observers or clients), a Fix campaign an
active member with `findings:remediation:read`. Assigning adds nobody to
anything. An organization API key reads by its permissions and is never an
assignee or the one who finishes a job. A campaign the caller may not read
answers the same 404 as one that does not exist, for every job route.

A finding can be linked to a job to record what the work found. The linker
must see both; a Test campaign refuses another Test campaign's findings. A
link grants no access, and a reader is only told how many linked findings
they cannot view. When two findings are merged, the link follows the finding
that stays.

Every history line records the actor and where the change came from (`via`:
`web`, or `mcp` for an AI application), so a change made by an AI application
is marked. A read-only API key cannot change a job, its owner's assignment
included.

Routes, under `/api/v1/campaigns/{id}`: `work-items` (GET, POST with an
optional `Idempotency-Key`), `work-items/{wid}` (GET, PATCH),
`work-items/{wid}/findings` (POST), `work-items/{wid}/findings/{findingId}`
(DELETE) and `work-summary` (GET, job counts). Lists are pages of 50 with a
`next_cursor`.

Not built yet: screens for jobs, notifications (including telling the lead
about an offboarded assignee), fix task counts in the work summary, writing a
new finding from a job, and tools for AI applications.

## Access in the campaigns list

The list never shows a campaign the kind's own list hides: each kind is read
through its own service and its own rule, then the pages are merged.

| Kind | Needs | Rows | Figures |
|---|---|---|---|
| Test | `pentest:campaigns:read`, pentest module readable | team members only; administrators see all | a client gets no progress |
| Fix | `findings:remediation:read`, remediation module readable | a restricted reader: campaigns they created or own, or with a task holding a finding in their scope | progress and open tasks over the reader's scope |

The route needs either permission (403 with neither); another organization's
campaigns are never read (tenant from the token). Merging reads each kind
from its first row to the end of the requested page, so `page × per_page`
is capped at 1000 (400 beyond: narrow with filters). Both kinds are small
per organization (tens to hundreds of rows) and each read uses the kind's
`(tenant_id, …)` indexes.

## Campaigns page

`/campaigns` in the web console (`web/src/features/campaigns`) reads
`GET /api/v1/campaigns`. Tabs group stages: Active (`work`, `report`,
`verify`, `follow_up`, `on_hold`), Planned (`plan`), Closed (`closed`,
`canceled`); the tab, kind and type are in the address (`?tab=`, `?kind=`,
`?type=`). The Kind filter and the New campaign choices offer only the kinds
in the response's `kinds`; creating also needs the kind's write permission
(`pentest:campaigns:write`, `findings:remediation:write`), which the kind's
create route checks again. A row opens the campaign at `/campaigns/<id>`
(the page of its kind), where every campaign action lives. Old detail
addresses redirect there keeping the tab and the query: `/pentest/campaigns/<id>`,
`/remediation/campaigns/<id>`, `/pentest/findings?campaign=<id>`,
`/pentest/reports?campaign=<id>`, `/pentest/campaigns?id=<id>`. Every new
link, including the ones the server builds, uses `/campaigns/<id>`. The route has no client gate of its own (it needs
either kind's read permission; the sidebar entry is shown for either); the
API answers 403 with neither and the page shows the no-access state. The
old list addresses redirect: `/pentest/campaigns` to `/campaigns?kind=test`,
`/remediation/campaigns` to `/campaigns?kind=fix`.

A campaign's end date is a whole UTC day: an open campaign is late from the day
after it, and a delivered, closed or canceled one never is
(`web/src/features/campaigns/lib/past-end.ts`, used by the list and the page).
