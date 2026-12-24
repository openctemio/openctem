### Fixed: background work goes on at once after the server clock ran ahead and was set back

- When the server clock ran hours ahead for a moment and was set back, background jobs (sensor health, asset coverage, dashboards, vulnerability matching, ticket sync, threat alerts and others) waited until the clock reached that time again, also after a restart, and nothing said so. A job lease whose times cannot be real is now taken over at once, and the log names the job and how far ahead the time was. A valid lease is never taken.
- The same for work of one organization that waits for its last run: asset health, owner confirmation, the nightly dashboard check, automatic retests, reading changes from Jira and the hourly threat alert summary, and for the platform's version check. The time a ticket system asks to wait is still kept.
- Sign-in lockouts and other security waits are not changed.
- Docs: server/docs/operations/monitoring.md (the server clock ran ahead), server/docs/architecture/scan-lifecycle.md (controller leases, schedule watch)
