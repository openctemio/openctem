### Added: assigned checklist items appear in My work

- A checklist item of a pentest campaign assigned to a person now shows on My work, under Assigned to me: one row per
  checklist with the number of items that have no result, opening the campaign's Checklist tab on those items. It is
  shown to the campaign's leads and testers, who can record the result. The Assigned to me count includes these
  rows.
- New route `GET /api/v1/me/inbox/checklists`. `GET /api/v1/me/inbox/summary` and the `my_work` tool gain a
  `checklists` count (checklists with items left), which is part of the summary's `total`.
- Migration `20261229021027_pentest_checklist_items_assignee_index` builds an index concurrently; no upgrade step.
- Docs: server/docs/architecture/my-work.md
