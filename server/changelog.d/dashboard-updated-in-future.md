### Fixed: a dashboard no longer reads "Updated in 3h" after a host clock jump

- When the host clock briefly ran hours ahead (a virtual machine's clock stepped forward and back), the dashboard refresher stored snapshots stamped in the future: the header read "Updated in 3h" and the snapshot was not refreshed until real time passed the bad stamp. A stored `computed_at` more than five minutes ahead of the server clock is now computed again on the next open, and the refresher takes it at once (unless that refresh already failed). The attack surface posture score and the exploration summary follow the same rule.
- The web never shows a past event (computed, updated, created, last seen) as a future time: a time ahead of the browser clock reads "now" / "just now".
- No migration. Snapshots already stamped in the future heal on the first open or the next refresher pass after the upgrade.
- Docs: server/docs/architecture/dashboards.md
