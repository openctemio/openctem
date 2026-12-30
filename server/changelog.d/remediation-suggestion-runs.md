### Fixed: benchmark control suggestions can be accepted; a suggestion run ends only its own

- Accepting a suggestion that groups the findings of one benchmark control was refused with "cannot become a
  task yet". It now creates the action and one task per owner, like any other suggestion. The task list can be
  filtered by `action_kind=control`.
- A run of the suggestion generator ends only the suggestions it made itself. It used to end every open
  suggestion it had not produced in that run.
- Migration `remediation_action_kind_control` widens one check; no row changes. Going back a version turns
  accepted actions of this kind into `manual` ones and keeps their tasks.
- Docs: server/docs/rfcs/RFC-098-remediation-tasks.md
