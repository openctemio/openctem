### Added: the layout matrix reports a column cut beside a name that could give way

- New report-only matrix check `cutBesideName`: on a content-sized table, a cell of any column but the row's name that is cut by its column while the name column is wider than its readable 240 px by at least the missing width. The name is the column that gives way first (decision D6). It moves to the failing checks once a full sweep has recorded what it finds.
- Docs: web/docs/ui-style-contract.md
