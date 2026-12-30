### Changed: remediation campaign lists and task notifications follow finding access

- A person limited to some assets sees a remediation campaign through the findings they may open, the same rule as the
  task list. Changing a campaign needs the same.
- A notification about a remediation task is listed, counted and sent only to people who may open at least one of the
  task's findings. Owners and administrators are unchanged. No stored row is changed; an unread number can go down.
- No migration and no upgrade step.
- Docs: server/docs/architecture/remediation-tasks.md
