### Added: remediation list views, order by urgency and change of many tasks

- `GET /api/v1/remediation/tasks` takes `view=decide|doing|done`, `unassigned`, `source` and `sort=urgency`; each row can say why it is above the next one (`why_urgent`).
- Search also finds tasks by file path, CVE id and asset name, for people who may read findings.
- `POST /api/v1/remediation/tasks/bulk` assigns, dates, holds or resumes up to 200 tasks, with a result for each and one notice per new owner.
- Migrations 20270101113850, 20270101113852 and 20270101113854 add columns and indexes; no data is rewritten. The columns fill as the background recompute reaches each task.
Docs: server/docs/specs/remediation-list.md
