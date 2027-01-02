### Added: a command that splits past open counts

- `open-work-recount` fills, for the stored days of the risk trend, the part of the open count that is not informational, from each organization's finding history. It previews by default, prints the days, the mismatched days and the days left blank, and `-undo` reverses a run. Stored open counts never change, and it never runs by itself.
- Past days use each finding's current severity. A day older than the finding history, or whose recounted work is larger than the stored count, stays blank.
- Docs: server/docs/architecture/dashboards.md
