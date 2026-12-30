### Fixed: a report no longer waits for ever when the server stops at the wrong moment

- When the server stopped just after it gave up on a sensor's results, or while it was finishing them, the report stayed "queued" or "processing" for ever, and a scan step waiting for it did not go on. The server now looks every 10 minutes for such reports, marks them as not saved and, for 30 days after their last change, tries them again like any other failed report.
- A run that says a report could not be saved now also says that the server keeps the raw data for 30 days.
- **Upgrade note:** no action. Reports left behind like this are marked as lost at the first start. Those that last changed more than 30 days ago are not saved any more; their raw data is kept 30 more days from that start and is then deleted. There is no page or command to save such a report. To keep the raw data longer, make a backup of the database within those 30 days, and keep the encryption key with it.
- Migration `20261230012216_stranded_report_kept`: one nullable column on ingest_reports, no table rewrite.
- Docs: server/docs/specs/lost-report-on-its-run.md, server/docs/specs/failed-report-runs-again.md
