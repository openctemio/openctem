### Fixed: work on a dashboard is no longer lost without a word

- A dashboard saved in one tab, or by one person, was replaced by the next save from an older
  copy, and nobody was told. The server now refuses that save, and the person chooses: load the
  newer version, save their own as a copy, or go on editing. API callers opt in with
  `expected_revision` (the `revision` they read); without it a save replaces the dashboard as before.
- Unsaved changes in the editor and in the details form ask before they are dropped: on switching
  dashboard, following a link, using the command palette, switching organization, and with the
  browser's Back button. The Back button now asks on every page that warns about unsaved changes.
- "New dashboard" stores nothing until it is saved. It left an empty "My dashboard" behind.
- When the list of dashboards cannot be read, the page says so and offers Retry instead of
  "You have no dashboards yet". The details form of a dashboard that is not there says that too,
  instead of grey boxes.
- In the editor, a step that changes nothing no longer counts as a change.
- Docs: server/docs/architecture/dashboards.md
