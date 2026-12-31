# Platform changes in the organization's log

- Status: Building
- Design: none

## Problem

A platform administrator can lower an organization's limit, lock a module or
force scan approval. Only the administrators' log says so. The organization
notices that something stopped working and cannot see what changed, when or why.

## Requirements

- **R1.** A change by a platform administrator to one organization's limits,
  modules, monthly AI use, shared sensors or scan approval is one entry in that
  organization's audit log, with the value before, the value after and the time.
  A [temporary limit](temporary-limits.md) also says its end date and the limit
  after it; removing one says which limit is back.
- **R2.** The entry holds the reason given with that change. A reason written
  before the upgrade never reaches the organization, also not through the
  console filling it in again.
- **R3.** The entry says "platform administrator". No name, e-mail, id, address,
  browser or second-step detail of the person is in any column. The
  administrators' log keeps the person.
- **R4.** The entry is written before the change. When it cannot be written, the
  change is not made and the answer is 503.
- **R5.** When the change fails after the entry, a second entry with the result
  "failure" says so, without the internal error.
- **R6.** An entry is in the log of the organization it is about and in no other.
- **R7.** Secrets in a value or a reason are masked.
- **R8.** Every console route that changes one organization is classified: it
  writes this entry, has an entry of its own, or changes no setting. A new route
  without a class fails a test.
- **R9.** The console says beside the reason that the organization will see it.

## Acceptance scenarios

1. **A limit is lowered** (R1, R2, R3)
   - Given an organization with a limit of 5,000 assets
   - When an administrator sets 3,000 with the reason "contract 2027"
   - Then its owner reads one entry: platform administrator, limit 5,000 to
     3,000, "contract 2027"
2. **The log is away** (R4)
   - Given the organization's log cannot be written
   - When an administrator changes any of these settings
   - Then the answer is 503 and the setting is as before
3. **An old reason** (R2)
   - Given a limit whose reason, from before the upgrade, is "unpaid invoice"
   - When an administrator changes or removes the limit
   - Then no entry of the organization holds "unpaid invoice"
4. **Nothing to remove** (R1)
   - When an administrator removes a limit that is not set
   - Then the answer is 404 and there is no entry

## Permissions and isolation

- Who may do it: unchanged for the changes; reading needs `audit:read` in the
  organization.
- Another organization: its log and its API answer hold nothing of it.
- What could be abused, and what stops it: an administrator's internal note
  reaching the organization (old reasons are never copied, the field says who
  reads it); learning who the administrator is (R3); a change nobody can see
  (R4).
- Audit: `platform.setting_changed`, severity high.

## Data

- Migration: none.
- Existing data: unchanged. Earlier changes are not added to the log.
- Size: one small row for each change.

## Interface

- Audit log of the organization: "Setting changed by a platform administrator",
  actor "Platform administrator".
- Console, under the reason: "The organization will see this reason."
- `PUT` and `DELETE /api/v1/admin/tenants/{tenantId}/ai-budget` take an optional
  `reason` of at most 500 characters.

## Out of scope

- A message to the organization's owners beside the entry.
- Changes by the control plane of a hosted service, and of the platform default
  that many organizations follow.
- The entries about sign-in, the first owner and the audit chain:
  [organization-log-names-no-administrator.md](organization-log-names-no-administrator.md).

## Open questions

| Question | Answer |
|---|---|
| Does the organization read why it was suspended? | No, unchanged: the entry says that it was suspended, not why. |

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R6 | `internal/infra/http/routes` `TestPlatformChange_WrittenToOrganizationLog_DB`, `TestPlatformActor_LeavesOutTheAddress_DB` |
| R2 | `TestPlatformChange_OldReasonsStayInternal_DB`; console `admin-limits.test.tsx` |
| R4 | `TestPlatformChange_NoRecordNoChange_DB` |
| R5, R7 | `TestPlatformChange_NoSecrets_DB` |
| R8 | `TestPlatformChange_EveryOrganizationWriteIsClassified` |
| R9 | console `admin-limits.test.tsx` |
