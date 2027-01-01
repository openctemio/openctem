# List that says what needs a person

Used by the Sensors list; use it for another list whose rows can be broken.

- One sentence above the list, in the shared `Alert`: all is well (success
  icon), or what is wrong and one outline button. Never a second notice on the
  same page, and no metric tiles that repeat it.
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

The rules every page follows: [visual-style.md](visual-style.md).
