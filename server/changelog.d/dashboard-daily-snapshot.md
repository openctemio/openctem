### Added: the open findings are recorded every day

- From the upgrade on, the platform stores each UTC day how many findings are open, overdue, without a deadline, reachable from the internet and known exploited, how old the oldest one is, and how many assets have a primary or secondary owner: for the organization, each business service, each business unit, and what is in none. A later change of a priority, an owner or a service no longer changes these past figures. No page shows them yet.
- The history starts on the day of the upgrade. Earlier days cannot be filled in, and a day on which the platform did not run stays missing.
- Migration `dashboard_open_day` adds one empty table and its indexes and changes no existing data.
- Docs: server/docs/architecture/dashboards.md
