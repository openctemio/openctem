# Removing a sensor

- Status: Building
- Design: none

## Problem

The console offered disable, revoke and delete for what a person means by two
things: rest a sensor, or remove it. Delete loses the job history and sat next
to the other two. A revoked sensor stayed in the list and in every total.

## Requirements

- **R1.** The console offers Pause or Resume, Pair again and Remove on a
  sensor. Remove revokes: the key is cancelled at once, findings and history
  stay.
- **R2.** Remove asks once, without typing, says the key is gone for good,
  offers Pause beside it and then shows how to clean the host.
- **R3.** A removed sensor is in no list, no total and no limit, except in the
  list filtered by the status removed.
- **R4.** The removed list shows when each was removed and by whom. A name that is
  an e-mail address is shown by the part before the @.
- **R5.** Delete for good exists only for a removed sensor, needs
  `sensors:delete` with step-up and asks for the name. With
  `require_removed=true` the server answers 409 for a sensor that is not
  removed.
- **R6.** An action a person may not use is not shown.

## Acceptance scenarios

1. **Remove** (R1, R2): one confirmation, no typing; the command for the host
   follows.
2. **Counts** (R3): a removed sensor is left out of the list, the count and the
   health, type and mode figures; asking for status removed returns it.
3. **Who and when** (R4): the removed list names the person and the day.
4. **Delete** (R5): a sensor in use is refused with 409; a removed one is
   deleted; a member gets 403 and another organization 404.
5. **No right** (R6): a viewer sees no action.

## Permissions and isolation

- Who may do it: remove needs `sensors:write` or `sensors:revoke`; delete for
  good needs `sensors:delete` with step-up.
- Data scope: sensors are configuration of the organization; none.
- Another organization: 404. The name of the person who removed a sensor is
  read only with that organization's sensor.
- What could be abused, and what stops it: removing is destructive for the key,
  so it is confirmed and audited; a stolen key is cut off by the same act.

## Data

- Migration: two nullable columns on `sensors` (`revoked_at`, `revoked_by`).
- Existing data: unchanged. A sensor removed before the upgrade has no date and
  no name in the list. An older server ignores the columns.
- Size: sensors are few.

## Interface

The sensor answer has `removed_at` and `removed_by_name`. The list leaves
removed sensors out unless `status=revoked`. `DELETE
/api/v1/sensors/{id}?require_removed=true` refuses a sensor that is not removed.
Without the parameter it keeps deleting any sensor for one more release.
