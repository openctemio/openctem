### Added: a change of a finding's tags is in its history

- Adding or removing tags, by a person or by an automation, writes an entry to the finding's
  history and to the audit log (`finding.tags_changed`): what was added, what was removed and who
  did it. Saving the same tags again writes nothing.
- The limits of a change of many findings and the audit entries of a dismissal are now applied by
  the service behind the routes. A change over a limit is still answered with status 400, the code
  `BAD_REQUEST` and the same sentence.
- Docs: server/docs/architecture/finding-status-lifecycle.md, server/docs/architecture/findings-bulk-by-filter.md
