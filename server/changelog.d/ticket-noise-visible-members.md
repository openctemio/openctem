### Fixed: "Findings per ticket" counts only findings the reader may see

- The ticket noise breakdown "Findings per ticket" counted every current member of a task issue and every finding link of an issue, including findings on program-only assets and pentest findings of a campaign the reader is not on. It now counts only findings that pass the same rules as every finding widget (data scope, pentest member rule, no branch-only finding, none on a deleted or program-only asset). An issue with no such finding is left out of "Findings per ticket" and "Tickets per team per week".
- No migration.
- Docs: server/docs/architecture/dashboards.md
