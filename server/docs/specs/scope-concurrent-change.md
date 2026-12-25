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

6. **In the console** (R2)
   - Then the lists show the current state, and the message says that somebody
     else changed it and that nothing was saved
   - And the edit form closes, because it shows the earlier state.

## Out of scope

- Removing a scope entry: it only ever takes scope away.
