### Behaviour change: compensating controls no longer lower finding priority

- A compensating control on an asset lowers the asset risk score only. It no longer moves a finding one priority level down, and so no longer gives it more time to be fixed. The finding's page says that a control exists.
- Leaked secrets stop being lowered at once.
- An organization that has an effective control keeps the old rule for 30 days from the upgrade. Its owners and administrators get a notice with the number of findings that will move up, and a reminder 7 days before the date. They can apply the change earlier under Controls.
- When the change applies, priorities are computed again. A finding that moves up may get an earlier due date: the earlier of its old date and today plus the time allowed for its new priority, so none becomes overdue at once. No upgrade step rewrites stored due dates.
- Upgrading needs no action and deletes no data.
- Docs: server/docs/specs/compensating-controls-and-priority.md
