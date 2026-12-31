### Fixed: an exception that covers no finding names no approvals

- Request an exception on a remediation task: when no finding can be covered, the dialog says why each one is left out. It also said ": 0 approvals needed" and "Another approver decides. Eligible approvers: 0."
- Docs: server/docs/architecture/remediation-tasks.md
