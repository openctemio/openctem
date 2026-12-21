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
