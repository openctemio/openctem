### Fixed: pentest reports, CI wizard, threat-intelligence feeds and campaign start say what will happen

- Pentest reports: Generate report is shown to a campaign lead and to an organization administrator; a tester or observer sees it disabled with "Only the campaign lead can generate reports" instead of a 403 after filling the dialog. A client sees each delivered report as Delivered (one status), with Download and Preview, and no selection column.
- Pentest campaigns: Start testing asks first when the readiness line still lists something missing (dates, authorization letter, lead and tester, scope), naming it. Closing a campaign refreshes its test credentials list at once, since the server deleted them. A finding in review shows its decision menu as Review. The new-finding campaign picker gives the real reason (testing is finished) for a campaign in reporting.
- CI, Connect a provider: the projects step says that connecting also adds the projects to the scope.
- Threat intelligence, Sync status: read only (the platform runs the feeds): no Sync now and no on/off switch that failed with "HTTP error"; feeds have names and descriptions (GitHub advisories, NVD, OSV, advisory cards, program feed); a next import in the past reads "overdue".
- Docs: none (these are corrections to what the existing pages offer; no setting, route or documented behaviour changes)
