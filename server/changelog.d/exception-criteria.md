### Changed: an exception must name what it covers

- An exception whose pattern fits every finding (rule ID `*`, path `**`) is refused, also when it only adds a tool name. The message says what to add: a rule ID, a path or an asset. The same check runs when an exception is edited or approved.
- Exceptions of this kind that exist already are not changed or removed. The list and the detail mark them "Covers everything", and the API returns `covers_everything`. Please replace them by exceptions that name a rule, a path or an asset.
- Docs: server/docs/architecture/suppression-rules.md
