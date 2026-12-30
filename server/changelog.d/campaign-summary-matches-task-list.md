### Fixed: a campaign's task count matches its task list

- The campaign summary counted tasks by a rule of its own: archived tasks were left out while the campaign's task list shows them, and a reader restricted by data scope or by the pentest member rule could get a count that differed from the rows listed (a canceled task seen through the findings it held, a task they own, a pentest task they may not see).
- The summary now counts a task as visible by the same condition as the task list, so tasks plus the new archived_tasks equals the list's total for every reader; hidden_tasks counts the rest. The finding figures follow the task counters' scope rule.
- The campaign page and the campaigns list name the archived tasks beside the task count.
- Docs: server/docs/architecture/remediation-campaigns.md (Summary section).
