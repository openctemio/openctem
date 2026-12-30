# A temporary limit keeps the limit under it

- Status: Building
- Design: [limits](../architecture/limits.md)

## Problem

A platform administrator raises an organization's limit for a few weeks. The
new row replaced the old one, and after its end date it was ignored, so the
organization ended up with no limit at all instead of the one it had before.
Nobody was told. Solved when a limit of 5,000 raised to 10,000 until a date is
5,000 again after that date, everywhere it is checked.

## Requirements

- **R1.** A limit with an end date keeps the limit an administrator had set
  before it. From the end date that earlier limit applies again, with its own
  reason, without anybody or any job doing something.
- **R2.** When there was no earlier limit, the state after the end date is the
  one without an administrator's limit: the limit of a configured source if
  there is one, otherwise unlimited.
- **R3.** A second temporary limit replaces the first and keeps the same earlier
  limit. The first temporary limit never becomes the earlier one.
- **R4.** Removing a temporary limit before its end puts the earlier limit back
  at once. Removing a limit without an end date, or one whose temporary part has
  ended, removes it.
- **R5.** A limit without an end date replaces both the temporary and the earlier
  one.
- **R6.** The administrator may say what applies afterwards (`limit_after`, -1 for
  unlimited), instead of the earlier limit.
- **R7.** Temporary limits stored before this version have lost their earlier
  limit. The product does not guess it. It lists them for platform administrators,
  the ended ones included, and enforces nothing new. A limit without an end
  date, or `limit_after`, settles one and takes it off the list.
- **R8.** A server of the version before, running next to a new one during an
  update, does not lose the earlier limit when it saves a temporary one.
- **R9.** Every check and every page uses the same resolved value.
- **R10.** The API returns the end date and the limit after it, to platform
  administrators and to the organization's owner and administrators.

## Acceptance scenarios

1. **Back to the earlier limit** (R1, R9): given 5,000 assets, when 10,000 is set
   until a date, then 10,000 applies until that date and 5,000 from it, in the
   check, the room left, the usage page and the single value.
2. **Nothing set before** (R2): given no limit, a temporary 100 ends unlimited; with
   a source limit of 50 it ends at 50.
3. **A second temporary limit** (R3): 5,000, then 10,000, then 20,000, ends at 5,000,
   also when the second is set after the first has ended.
4. **Removed early** (R4): 5,000 applies at once. Removing again removes that too.
5. **Rows from before** (R7): a stored 10,000 with an end date and nothing else is
   listed, before and after its end date; a permanent limit is not.
6. **Two versions** (R8): the statement the earlier version sends, run on the new
   table, keeps 5,000.
7. **Another organization** (R1): organization B's limits never change with A's.
8. **Refusals** (R6): `limit_after` below -1, or without an end date, is 400.

## Permissions and isolation

- Who may do it: unchanged. Setting and removing a limit needs `ops_admin`; reading
  limits and the list needs a platform administrator session. The organization's
  own view needs its owner or administrator and takes the organization from the
  credential.
- Another organization: every statement filters on `tenant_id`; the earlier limit
  lives in the same row as the limit, so it cannot come from another one.
- What could be abused: an organization left unlimited by accident, which this
  closes. The organization's own view shows no reason and no administrator.
- Audit: the platform log entries `organization.limit_set` and
  `organization.limit_removed` also record what applies afterwards.

## Data

- Migration `temporary_limits_keep_base`: five empty columns on `tenant_limits`
  and a trigger that fills them. No row changes. The trigger, not the server, keeps
  the earlier limit, so a server of the earlier version keeps it too.
- Existing data: unchanged. A temporary limit from before has no earlier limit
  recorded and is listed (R7).
- Going back: the down migration first turns ended temporary limits into the
  limit that applies, then drops the columns. A temporary limit still running
  loses its earlier limit, as before this version.
- Size: at most 19 rows for each organization.

## Interface

- `PUT /api/v1/admin/tenants/{tenantId}/limits/{key}` takes `limit_after`.
- `GET /api/v1/admin/tenants/{tenantId}/limits` and `GET /api/v1/organization/limits`
  return `expires_at` and `limit_after`; the administrator's also
  `limit_after_unknown`.
- `GET /api/v1/admin/limits/without-previous` lists what R7 names.

## Out of scope

- Pages. They show the new fields in a later change.
- A module locked with an end date. The administrator changes one lock there, and
  a locked module that opens on its date is what the date says.
- A server of the earlier version that removes a temporary limit while both run
  removes the earlier limit with it.

## Tests

| Requirement | Test |
|---|---|
| R1, R9 | `internal/infra/postgres` `TestTemporaryLimit_ReturnsToThePreviousValue` |
| R2 | `TestTemporaryLimit_NothingSetBefore` |
| R3 | `TestTemporaryLimit_SecondOverTheFirst` |
| R4, R5 | `TestTemporaryLimit_RemovedEarly`, `TestTemporaryLimit_PermanentReplacesBoth` |
| R6 | `TestTemporaryLimit_AfterIsChosen`, `internal/infra/http/handler` `TestSetTenantLimit_After` |
| R7 | `TestTemporaryLimit_RowsFromBeforeAreListed` |
| R8 | `TestTemporaryLimit_EarlierVersionKeepsThePrevious` |
| R10 | `internal/infra/http/handler` `TestLimits_ReturnTheValueAfter` |
| Isolation | `TestTemporaryLimit_CrossTenant` |
| Migration | `TestTemporaryLimitsMigration_UpDownUp` |
