### Fixed: work that starts by assigning acts like any other start

- "Assign to asset owners" starts work on confirmed findings that go to a person. Linked tickets can now move and automations on a status change can now start when work starts this way, as they do for any other start.
- The new assignee hears once about the work that started, however many findings there are.
- An assignment that starts no work is as before. Automations keep their hourly limits.
- The question before "Assign to asset owners" says so, and so does the page that confirms a change of an AI application.
- Docs: server/docs/architecture/asset-ownership.md
