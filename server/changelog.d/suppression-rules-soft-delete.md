### Behaviour change: deleting a suppression rule keeps it, marked deleted

- `DELETE /api/v1/suppressions/{id}` no longer removes the rule. It sets status `deleted` with `deleted_at` and `deleted_by` and keeps every criterion; the rule stops matching findings at once. What the rule hid is lifted exactly as before (findings reopen unless another active rule covers them), and the `deleted` audit row is written as before.
- The default list hides deleted rules; `?status=deleted` shows them and `GET /suppressions/{id}` still returns one, read only. A second delete, or an edit or review clear of a deleted rule, answers 409.
- Migration `suppression_rules_soft_delete` adds the nullable columns `deleted_at` and `deleted_by` and the `deleted` status value; no row is rewritten. Its down migration removes the deleted rules.
- Docs: server/docs/architecture/suppression-rules.md
