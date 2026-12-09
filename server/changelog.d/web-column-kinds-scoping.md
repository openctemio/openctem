### Fixed: scoping tables give their width to the name, not to empty room

- Attacker profiles, Business services, Business units, Compliance, Crown jewels, Cycles, External attack surface, Letters of authorization and the scope entries and exclusions tables: every column says what it holds (name, status, date, number, person, chips), so dates, chips, counts and statuses are shown whole and the row's name takes the spare width instead of leaving room empty before the row menu.
- Several chips in one cell (attacker capabilities, data handling, compliance scope, crown-jewel finding counts) stay on one line and fold into "+N" instead of wrapping the row.
- External attack surface: the service facts are one line that folds into "+N", as on the asset inventory.
- Letters of authorization: "Valid from" and "Valid until" are two date columns instead of one range cut at its edge.
- Docs: none (layout of existing tables, no documented behaviour changes)
