# Two changes of one scope entry at the same time

- Status: Building
- Design: docs/architecture/authorization-matrix.md, "Scope exclusions"

## Problem

A scope entry or exclusion is read, changed and written back in full. When two
people change the same one at the same time, the later write can put the older
status or approval back. It is solved when the later write is refused instead.

## Requirements

- **R1.** A change of a scope entry or exclusion, and the removal of an
  exclusion, is saved only over the state it was read from.
- **R2.** Otherwise nothing is saved, and the answer is 409
  `SCOPE_ENTRY_CHANGED`. The page loads the entry again
  and says that somebody changed it in the meantime.
- **R3.** One that no longer exists is still answered 404.
- **R4.** Several entries saved together are saved all or none.
- **R5.** Only a change that a person could be deciding about counts: status,
  reason, dates, tier, approvals, testing mode and the like, also when the
  platform makes it (an expiry, an unanswered confirmation). What the platform
  notes for itself on the row does not count: that the approvers were reminded,
  that a confirmation was asked. Nobody's save is refused because of it.
- **R6.** A save does not take such a note away either.

## Acceptance scenarios

1. **Corrected while rejected** (R1, R2)
   - Given an entry that waits for approval
   - When one person corrects it while another rejects it
   - Then the correction is refused and the entry stays rejected.
2. **Edited while lifted** (R1, R2)
   - Given an exclusion in effect
   - When one person edits its reason while another lifts it
   - Then the edit is refused and the exclusion stays lifted.
3. **Removed while approved** (R1, R2)
   - Given an exclusion that waits for approval
   - When one person removes it while another approves it
   - Then the removal is refused and the exclusion is in effect.
4. **Again** (R1)
   - When the refused change is made once more
   - Then it is saved.
5. **Gone** (R3)
   - When it is removed while another person changes it
   - Then the change is answered 404.
6. **Reminded while approved** (R5, R6)
   - Given an entry that waits for approval
   - When the approvers are reminded while one of them approves it
   - Then the approval is saved, and the reminder stays recorded.
7. **Confirmation asked while changed** (R5, R6)
   - Given an entry that allows intrusive tests
   - When the platform asks for its confirmation while a person changes it
   - Then the change is saved, and the confirmation is still asked.
8. **Changed by the platform** (R5)
   - When an exclusion expires, or an unanswered confirmation lowers an entry,
     while a person changes it
   - Then the person's change is refused.
9. **Two approvals** (R1, R5)
   - Given an entry that needs two approvals
   - When two people approve it at the same time
   - Then one is refused, the other is kept, and the refused one can be made
     again.
10. **In the console** (R2)
   - Then the lists show the current state, and the message says that somebody
     else changed it and that nothing was saved
   - And the edit form closes, because it shows the earlier state.

## Design

Both tables have a `row_version`, as findings do. Every save by a person raises
it and is made only over the version that was read. A trigger raises it for every
other write that changes a column, so a new column or a new writer counts
unless it is named. The columns that do not count are named where the trigger is
created: `updated_at`, `approval_reminded_at` and `attestation_requested_at`.

`updated_at` is not used for this: the database sets it on every write, the
platform's notes included.

## Out of scope

- Removing a scope entry: it only ever takes scope away.
