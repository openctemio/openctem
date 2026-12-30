### Fixed: a report no longer waits for ever when the server stops at the wrong moment

- When the server stopped just after it gave up on a sensor's results, or while it was finishing them, the report stayed "queued" or "processing" for ever, and a scan step waiting for it did not go on. The server now looks every 10 minutes for such reports, marks them as not saved and, for 30 days after their last change, tries them again like any other failed report.
- **Upgrade note:** no action. Reports left behind like this are marked as not saved at the first start. Those left behind more than 30 days ago are not saved late, and are then deleted with their stored data like every failed report of that age.
- Docs: server/docs/specs/lost-report-on-its-run.md, server/docs/specs/failed-report-runs-again.md
