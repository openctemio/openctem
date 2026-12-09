### Fixed: counts, sizes and durations are written one way everywhere

- Counts in tables, sheets and sentences are grouped in the reader's language ("2,147,483,647",
  "2.147.483.647" in Vietnamese); a number of four digits or more passed into a translated
  sentence is grouped too, except numbers that name something (a port, a year, a version).
  Before, one screen could show "2147483647" beside "2,147,483,647" (asset groups, scan
  detail, scan runs, import receipts, the editor's character counter).
- File sizes go up to GB, TB and PB ("8 GB", not "8589934592.0 MB") on report templates,
  pentest attachments and reports, evidence files, scanner templates, AI knowledge sources,
  sensors and the platform console; the console now writes "GB" like the app.
- Durations go up to days and years ("73y 42d", not "640500h 15m") on scan runs, run
  deadlines, sensors and workflow step timeouts.
- The KEV "added" date on an emerging threat is a localized date, not "2026-07-06".
- Docs: none (display formatting only, no documented behaviour changes)
