### Added: a change of a finding's tags is in its history

- Adding or removing tags, by a person or by an automation, writes an entry to the finding's
  history and to the audit log (`finding.tags_changed`): what was added, what was removed and who
  did it. Saving the same tags again writes nothing.
- The limits of a change of many findings and the audit entries of a dismissal are now applied by
  the service behind the routes. Nothing changes for callers of the API.
- Docs: server/docs/architecture/finding-status-lifecycle.md, server/docs/architecture/findings-bulk-by-filter.md
