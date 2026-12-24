### Changed: background work stops when its person may no longer act

- Scheduled reports, asset group rules, dashboards, scheduled scans and queued uploads that run in the name of a person stop as soon as the person's account is deactivated, their membership ends or they hold no role. An asset group rule is paused and a scheduled scan is paused, as for a person who left.
- Report mails to members and push messages go only to active accounts.
- Docs: server/docs/architecture/authorization-matrix.md
