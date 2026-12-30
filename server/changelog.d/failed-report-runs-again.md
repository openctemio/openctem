### Added: results that could not be saved are saved later by themselves

- When the server accepted a sensor's report and could not save it, it now tries again by itself after 1, 6 and 24 hours, and once after an update. Before, only a new delivery by the sensor did, and the data was deleted after 7 days. It is now kept for 30 days from the first failure.
- An old report never replaces what a newer scan found: closed findings stay closed, and nothing is closed because the old report does not list it.
- A rescan by a network scanner no longer closes findings while one of its reports is missing.
- After the update, reports that failed in the last days and are still kept run once. A report of a revoked sensor does not.
- Migration `20261229190101_failed_report_runs_again`: five columns on ingest_reports, nullable or with a constant default, no table rewrite.
- Migration `20261229190102_failed_report_runs_again_index`: a partial index, built without blocking writes.
- Docs: server/docs/specs/failed-report-runs-again.md, server/docs/architecture/sensors.md, server/docs/architecture/sensor-result-binding.md
