### Fixed: every step of a suppression rule is in the audit log

- Creating, editing and rejecting a suppression rule, and a rule reaching its end date, now each leave an entry in the organization's audit log (`suppression_rule.created`, `.updated`, `.rejected`, `.expired`). A rule its requester may decide alone also leaves the `suppression_rule.approved` entry when it is created. Until now only approval, review and deletion were there. Earlier steps are not added afterwards.
- Docs: docs/architecture/suppression-rules.md
