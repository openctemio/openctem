# Compensating controls and finding priority

- Status: Building
- Design: none

## Problem

A compensating control on an asset (active, last test passed, not expired,
reduction of at least 25 percent) moves every finding on that asset down one
priority level, including leaked secrets. A control says something about the
asset, not about one weakness, so it should count in the asset risk score and
not in finding priority or due dates.

## Requirements

- **R1.** A compensating control does not change a finding's priority or due
  date once the organization's end date is reached, or when the organization
  has no end date.
- **R2.** A leaked secret is never lowered by a control, including before the
  end date.
- **R3.** The control still lowers the asset risk score. No control, asset
  link or test result is deleted or changed.
- **R4.** An organization that has such a control at upgrade keeps the old rule
  for 30 days. Its owners and administrators get one notice at the upgrade and
  one reminder 7 days before the end, each saying how many findings will move
  up and that their due dates may come closer. An organization without one
  gets nothing.
- **R5.** A person who may write SLA settings can apply the change early. There
  is no postpone.
- **R6.** When the change applies, priorities and due dates are recomputed by
  the normal scoring worker. A due date only gets earlier, never earlier than
  today plus the time allowed for the new priority, so nothing becomes overdue
  at once. A recompute made after the end date and before the worker has queued
  the findings follows the same rules (R6 to R8).
- **R7.** Each finding whose priority changes gets its normal history entry,
  whose reason says that the control does not change the priority.
- **R8.** The change sends one summary per organization and no notification per
  finding. It runs in batches and has no second effect when it runs twice or on
  two servers.
- **R9.** A control added during the 30 days follows the same end date.

## Acceptance scenarios

1. **Notice period** (R1, R2, R4, R9). Given an organization with an effective
   control at upgrade, when a scan reports a critical reachable finding on the
   asset during the 30 days, then it ranks one level lower; a leaked secret on
   the same asset does not.
2. **End date** (R1, R6, R7, R8). Given the same organization, when the end
   date passes, then its open findings are queued once, their priorities move
   up, their due dates move no later than before, none is overdue, each has a
   history entry, and one summary is sent.
3. **Apply now** (R5). Given an organization in the notice period, when a
   person with `settings:sla:write` applies the change, then it applies at
   once; a second request changes nothing.
4. **No control** (R4). Given an organization with only a control that is
   untested, failed, expired, below 25 percent or linked to no asset, then it
   gets no end date, no notice and no card.

## Permissions and isolation

- Read the state: `settings:sla:read`. Counts and applying: `settings:sla:write`.
  Applying also asks the person to sign in again.
- The organization comes from the session, never from the path or body.
- The counts cover the whole organization and are numbers only; they are given
  only to a person who may write SLA settings.
- What could be abused: creating a control during the 30 days to rank findings
  lower (it ends on the same date, never covers a secret and never makes a due
  date later); moving the end date (no request writes it except applying, which
  sets it to now).
- Audit: applying early records who applied it and the counts at that moment.

## Data

- Migration: four nullable time columns on `tenants` and the scoring change
  source `control_rule`. No table rewrite.
- Existing data: no due date is changed by the migration. Rollback drops the
  columns and the `control_rule` change rows.
- Size: the count reads the open findings on assets with an active control, in
  pages of 1000, and writes nothing; its result is kept for a minute per organization, and
  one organization's count does not hold up another's.

## Interface

A card on the compensating controls page while the organization is in the
notice period: "From 30 Jan, compensating controls no longer lower priority.",
the counts, "Apply now" and "View controls".

- `GET /api/v1/sla-policies/control-lowering`
- `POST /api/v1/sla-policies/control-lowering/apply`

## Out of scope

- Lowering the priority of one finding because a control was shown to block it.
- Comments on tickets about the new priority.

## Open questions

| Question | Answer |
|---|---|
| A temporary block on an asset is not a standing control. | The change that adds a purpose to controls must add `purpose = 'standing'` to the migration condition and the lookup. |
| A later change lets a due date move later when a priority drops. | It must not move a date later because of a control during the notice period. |
| A "known to be exploited here" mark on a finding. | It must exclude the finding from lowering, like a leaked secret. |

## Tests

| Requirement | Test |
|---|---|
| R1 | finding: TestControl_NeverLowersPriority, TestControl_LowersUntilTheDate |
| R2 | finding: TestControl_SecretNeverLowered |
| R3 | postgres: TestControlLowering_ApplyTwice_DB |
| R4 | postgres: TestControlLowering_MigrationMatchesLookup_DB; controllowering: TestNotice_OncePerOrganization |
| R5 | unit: TestStepUp_CriticalTierIsExactlyTheCore; handler: TestControlLoweringHandler; postgres: TestControlLowering_ApplyTwice_DB; web: lowering-notice.test.tsx |
| R6 | finding: TestControlLoweringTally_NothingOverdueAtOnce; sla: TestApplier_ControlRiseNeverOverdue; finding: TestControl_RecomputeBetweenTheEndDateAndTheApply, TestControl_SeverityRecomputeAfterTheEndDate; reclassify: TestProcessQueue_RecomputeAfterTheEndDateFollowsTheControlRule; postgres: TestControlLowering_Due_DB |
| R7 | finding: TestControl_ChangeHasHistoryEntryAndNoEvent |
| R8 | finding: TestControl_ChangeHasHistoryEntryAndNoEvent; postgres: TestControlLowering_ApplyTwice_DB |
| R9 | finding: TestControl_LowersUntilTheDate |
