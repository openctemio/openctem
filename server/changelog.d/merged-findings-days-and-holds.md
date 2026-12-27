### Changed: what you see after two findings are merged

- A finding that was open and takes over an accepted risk or a false alarm from its duplicate now closes on the day of the merge. Before, it took the old date of that decision, so the open count of past days changed. The end date of the acceptance and its approver stay, and it does not count as a fix.
- A finding held for a check is shown again when its duplicate was already open. Before, the merge could hide the open one. When only the duplicate was open and it was held, the finding that stays is held too. Its timeline says which of the two happened.
- The open count of past days stays the same after a merge, and undoing a location merge gives back what was there.
- The timeline of the finding that stays says "merged a duplicate into it" instead of "marked it as a duplicate".
- Docs: server/docs/architecture/deduplication.md, server/docs/architecture/held-findings.md, server/docs/architecture/dashboards.md
