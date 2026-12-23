### Changed: Jira Priority comes from the priority class (P0 to P3) for new mappings and new tickets

- A Jira field named Priority is now suggested from the finding's priority class, and the presets Security bug and Service desk incident fill Priority as P0 Highest, P1 High, P2 Medium, P3 Low. The map is built from the project's own option names, English and Vietnamese; an option named P0 to P3 is that class. When several classes share one option, the check gives a note. Severity still fills a field named Severity.
- A ticket created without a field mapping sends the priority class too, unless the organization edited its severity table or default priority: those values stay as they are. A finding with no class uses the severity table.
- With a field mapping, a finding that has no priority class yet is sent without Priority, so Jira applies the project's own default. A project that requires Priority refuses the ticket and the error names the field; the retry works once the finding has a class.
- Saved mappings are not changed and tickets that exist are not touched. Fields are written when the ticket is created.
- Docs: server/docs/how-to/configure-jira-ticketing.md, server/docs/specs/jira-priority-from-priority-class.md
