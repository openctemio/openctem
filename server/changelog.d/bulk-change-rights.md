### Changed: a bulk change by filter follows its author's access while it runs

- A change of all matching findings reads its author's membership, permissions and data access again before every 100 findings. If the author no longer has access, or no longer has a permission the change needs, it stops: what was changed stays, and the result says how many findings were changed, how many were not reached and why. Findings the author can no longer see are skipped and counted.
- Bulk dismiss does the same before every 100 findings and before it asks for approval of the rest. Findings that were not reached are skipped with the reason `access_lost`.
- API: an operation can end with the status `stopped`, with `stop_reason` (`person_inactive` or `permission_lost`). Every operation now has `remaining`, the number of items that were not reached.
- Migrations 20261224054559 and 20261224054600 allow the new status. No data is changed.
- Docs: server/docs/architecture/work-rights.md
