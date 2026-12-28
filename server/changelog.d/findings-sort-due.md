### Changed: findings of the same priority and severity come in the order they are due

- With no sort chosen, the findings list, its export and search put the overdue and nearest due findings first within one priority and severity. A closed finding has no due date here. My team's queue in My work follows the same order.
- API: `sort=open_sla_deadline` is new; the default is now `priority_class,severity,open_sla_deadline,-created_at`.
- Upgrade: two migrations build one index on findings concurrently and then drop the one it replaces. The table stays writable and the API need not stop. No data changes.
- Docs: web/docs/findings-list.md
