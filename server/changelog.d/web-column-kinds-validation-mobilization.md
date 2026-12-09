### Fixed: validation and mobilization tables give their width to the name, not to empty room

- Attack simulation, Controls, Control testing, Automations (workflows and recent runs), Priority rules, Exceptions and Retests: every column says what it holds (name, status, date, number, chips), so dates, chips, counts and schedules are shown whole and the row's name takes the spare width instead of leaving hundreds of pixels empty before the row menu.
- Every table: a value longer than its usual width (a count with its rate, a long date) is shown whole before a long name takes the spare room, and a row with a blank name no longer holds the name column at its widest name, which made the other columns drop.
- Automations: the success rate is its own column.
- Several chips in one cell (workflow steps, rule conditions, retest results) stay on one line and fold into "+N" instead of wrapping the row.
- Docs: none (layout of existing tables, no documented behaviour changes)
