### Fixed: finding changes after your own comment, and findings added by hand

- After a person's own comment or watcher change, setting the status, severity or assignee of a finding was refused with "Someone else changed this finding". Every update of a finding moves its version; a `409 FINDING_CHANGED` now also names the stored `severity` and `assignee_id`, and the console sends the write again on the new version when the field it writes did not change. A change of that same field is still reported as someone else's change.
- A finding added with Add finding is stored with the title and description the person typed (`title` and `description` on `POST /findings`), so it is listed, searched and shown like any other finding, and its status, severity and assignee can be changed (only pentest, bug bounty and red team findings are managed in their own module). The confirmation links to the new finding.
- Docs: server/docs/architecture/finding-row-version.md
