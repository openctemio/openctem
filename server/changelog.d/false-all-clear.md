### Fixed: Pages no longer say "fine", "none" or 0 when nothing was checked

- Risk: an asset without open risk now says when it was last scanned, or "Not scanned yet". Asset groups and business units say how many of their assets were never scanned.
- Ticket field mapping: a check that fails says so and offers "Check again" instead of "No problems found".
- Notification channels: a connected channel that did not get its messages shows "Messages not delivered" with the number and the last reason, and counts under "Needs attention", also on the integrations overview and event forwarding. The delivery queue names messages that failed and are tried again.
- Attack surface, Technologies: weaknesses read "Cannot tell: version unknown" when the version is unknown.
- ATT&CK coverage counts every simulation that ran. A simulation that never ran no longer shows a detection rate of 0%.
- External attack surface: "No open external risks" shows only once an external asset is known. Validation coverage shows a failed read as an error.
- Exposures: an organization that was never scanned reads "Nothing scanned yet".
- Scans, Runs: failed runs, timed out included, have their own figure. Pending runs moved to the Status filter.
- API: new optional fields `last_scan` (assets), `scanned` (exposure statistics), `undelivered` and `delivery_unknown` (integrations), `retrying` (delivery queue statistics). New reads `GET /asset-groups/never-scanned` and `GET /business-units/never-scanned`.
- Docs: server/docs/architecture/asset-last-scan.md, server/docs/architecture/notification-system.md
