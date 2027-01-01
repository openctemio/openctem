### Changed: The open count is the findings to act on

- The executive summary, its CSV and print exports and the assistant's tools count informational findings apart: "Open findings N, plus M informational". Findings held for a check are counted apart too. No finding is closed, changed or deleted.
- Overdue findings, SLA compliance, the change over the period, top risks and crown jewels at risk count the work only.
- When a person lowered findings to info or none in the period, the summary, its CSV and its printed page say how many (`lowered_to_informational`).
- The executive summary adds `open`, `p3_work`, `new_work` and `resolved_work`. `findings_total` and `p3_open` keep their meaning and will be removed.
- `finding_stats` now answers `open` with an object instead of a number, and `get_program_figures` no longer sends `findings_total`.
- Docs: server/docs/architecture/dashboard-metrics.md
