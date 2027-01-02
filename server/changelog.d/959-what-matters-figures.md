### Fixed: crown jewels count as critical on Business impact

- Business impact counts every crown jewel as critical and says how many of them
  are rated lower. The asset's own rating is kept.
- The Crown jewels page shows that level, with the own rating in the sheet. The
  impact score, which nothing reads, is no longer a column or a form field; a
  stored score stays in the sheet, the export and the API.
- The asset statistics add `crown_jewels_by_criticality`.
- A business unit's risk score prints with one decimal, the letter upload
  messages and the "Runs on" words are translated, and "No sensor reaches this
  range" no longer runs over the next column.
- Docs: server/docs/architecture/dashboard-metrics.md
