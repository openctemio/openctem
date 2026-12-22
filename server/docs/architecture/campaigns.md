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

A type is a template inside a kind: default stage labels, default report
type and sign-off roles. Types are data: the key is stored in the `type`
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
