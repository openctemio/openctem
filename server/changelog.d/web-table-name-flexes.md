### Fixed: table columns are not cut while the name has room, and the row menu sits after the last column

- In every list table, the row's name is now the column that gives way first when room is short, down to a readable 240 px. A type, a last run, a schedule, a status reason or a task count is no longer cut to "Comple..." or "E..." beside a 500 px name (Scans, Scan runs and every other list).
- When a list has room to spare, the name column takes it. The other columns, each as wide as its content, and the row menu sit together at the row's end, so a table of few columns (Members, Tool source keys) no longer leaves 400 px of blank room before the row menu.
- Docs: web/docs/ui-style-contract.md
