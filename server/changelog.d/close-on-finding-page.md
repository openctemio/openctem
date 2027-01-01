### Added: Close a finding from its own page

- A finding that scans no longer find says so at the top of its page and drawer, with
  how many scans, how long it has been clean and how often it came back.
- A person who may verify findings closes it or keeps it open there; others read who will.
- "Proof of fix" no longer says Not available while a close waits for a person.
- The waiting list always shows the machine or repository name on narrow screens.
- `GET /api/v1/findings/{id}/closure-proposal` returns the waiting close of one finding.
- Upgrading adds a column and an index online; no downtime, no data changes.
- The close queue shows the machine name and the reason; the other columns are under Display when the screen is narrow.

Docs: server/docs/architecture/finding-verification-plan.md
