### Fixed: an empty table cell shows the same "—" everywhere

- Tables that drew their own "-" for a missing value (scans, scan runs, cycles, campaigns, findings approvals, notification history, certificates, exposure items, capabilities, closure review, content catalog, tools, scope approvals and more) now show the shared "—" with its "Not collected" hint. A test fails if a table draws its own dash again.
- Docs: none (presentation of existing columns; no behaviour or API change)
