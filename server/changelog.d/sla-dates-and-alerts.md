### Fixed: SLA deadlines, breach notices and dates

- A held finding past its deadline is reported overdue.
- A deadline moved later is announced again when it passes.
- Breach and at-risk notices use the policy of the finding's practice and skip assets that are out of scope.
- Changing a governing policy's known exploited cap recalculates open findings; changes that cannot move a date no longer do.
- The known exploited cap applies to reopened and published pentest findings.
- Ticket dates use the organization's time zone.
- The risk trend records no SLA figure for a day with no deadlines instead of 100%.
- The finding page no longer names a number of days for a date that was counted again.

Docs: docs/architecture/sla-escalation.md, docs/architecture/dashboard-metrics.md
