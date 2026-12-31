### Added: a finding has a reviewer beside the person who fixes it

- A finding names its `reviewer`, who decides whether it is real and whether the fix holds. Whoever may verify takes a free finding;
  giving it to somebody else also needs the right to assign. The first decision fills an empty place. Being the reviewer gives no
  access. One finding, up to 1,000 chosen findings and up to 10,000 that a filter
  selects can be changed; many findings send one notice. More than 500 chosen ones need `operator_approved: true`, and they count
  against the same hourly limit as an assignment.
- Findings also say who made the last triage decision: `triaged_by`, `triaged_at` and `triage_decision`, read from the history, so
  earlier decisions count too. An AI answer refused before the upgrade is not recognised, and nobody becomes a reviewer by it.
- New filters `reviewer`, `reviewer_id`, `triaged_by` and `triaged_by_id` for the list, its filter language, the exports and the MCP
  tool `list_findings`. The inbox summary counts what waits for your check (`to_review`), and its total counts each finding once.
- An AI application is told no names of people: in the MCP tools `reviewer` and `triaged_by` say `me`, `somebody else` or
  `nobody`. The finding's page shows the names.
- Every finding a bulk change leaves alone now has a `code` beside the sentence, by ids (status, assignee, reviewer, "mark fixed")
  and by filter. `POST /findings/bulk/assign` returns `rows` like the others.
- Upgrade: adds three empty columns and one index to findings, without blocking.
- Docs: server/docs/architecture/finding-status-lifecycle.md, server/docs/architecture/findings-bulk-by-filter.md
