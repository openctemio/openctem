### Fixed: the attack surface Changes page opens quickly on a large inventory

- The newest changes no longer wait for the totals: the page reads the rows first and the count of each kind separately. Totals of past days are stored once a day.
- A read that takes more than five seconds now answers that there are too many changes, instead of running on. For a member who may see only part of a very large organization, the 7-day and 30-day totals can be unavailable; the list still shows and says so.
- Grouped rows are per day: the same change on one asset on two days is two rows.
- `GET /api/v1/easm/changes` takes `counts=false` (rows only) and `group_day`. The default window starts at a UTC midnight.
- **Upgrade note:** no action. Two additive migrations (a new table and a concurrently built index on exposure events); the API does not need to stop. Stored totals fill in within minutes of the upgrade.
- Docs: server/docs/architecture/easm.md
