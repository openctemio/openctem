### Changed: who may approve an exception, and what the audit log records

- A person who changes what a waiting exception matches (rule id, tool or path) no longer approves it: like its requester, they need somebody else. This holds for everybody who changed one of these fields. The only active owner of an organization can still approve with a reason and a fresh code.
- The audit log records every exception somebody requests (`suppression_rule.created`), and every exception in force without another person because the approval levels let its requester decide (`suppression_rule.approved_alone`, High).
- The audit log records the result of a control test (`control_test.result_recorded`) with the status before and after. The evidence and the notes stay on the test.
- Docs: server/docs/api/suppressions.md, server/docs/architecture/suppression-rules.md
