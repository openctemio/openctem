# List that says what needs a person

Used by the Sensors list; use it for another list whose rows can be broken.

- One sentence above the list, in the shared `Alert`: all is well (success
  icon), or what is wrong and one outline button. Never a second notice on the
  same page, and no metric tiles that repeat it.
- The sentence counts each state under the filter's own word and leaves out a
  zero, so its numbers match the filter's.
- The button says "Fix" only to someone who may change the row, else "Open".
  A duration reads "For 2 days", with the full date on hover.
- A row has one status: a `TonePill` and at most one line under it that wraps
  and is never cut.
- Rows are ordered by urgency, then name, so a refresh does not move them.
- The two filters a person uses are `FilterSelect`s in the toolbar; the rest
  are under "More filters". A `FilterSelect` option may carry `help`, one
  plain sentence under it: this replaces a legend on the page.
- List actions that are not per row sit in one "..." that ends the toolbar.

**Component**: `Alert` in `src/components/ui/alert.tsx`, `TonePill` in
`src/features/shared/components/tone-pill.tsx`, `FilterSelect` in
`src/features/shared/components/filter-select.tsx`.

## The drawer behind a row

One sentence about the state above the tabs, then what to do about it, then
facts. Rarely needed detail goes in closed boxes (`SensorFold`), and checks
that passed collapse into one line of `DetailChecklist`. Commands to copy are
constants. An action the person may not use is absent.

The rules every page follows: [visual-style.md](visual-style.md).
