### Fixed: the Retests tab says why a retested finding stays pending, on a phone too

- A pending finding whose latest retest passed says "Waits for a lead or reviewer to close it" on a line of its own, never folded into the "+1" of the retest figures. History lists closed findings only; its empty text now says so, and that a finding with a passed retest stays under Pending until a lead or reviewer closes it.
- On a phone the Pending card shows the retest figure ("2 passed") and the waiting note.
- History reads "Not retested" for a closed finding that was never retested, instead of "0/0 passed" and 0 %.
- The Retest queue names the campaign of a finding from a closed (archived) campaign, marked "(closed)", instead of "Unknown campaign".
- The "+N" popover of every chip list is headed "{what}: 1 more" ("retest results: 1 more"), which reads right for one value too.
- Docs: none (defect fix; no documented behaviour changes)
