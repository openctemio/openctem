### Fixed: a canceled organization deletion can no longer be purged anyway

- The purge worker now claims an organization (new status `purging`) in one atomic update before it erases anything, and a cancel is refused with 409 once the grace period ended or the purge was claimed. Before, a cancel arriving while the worker was already running could report success while the data was deleted.
- A claim that did not finish is claimed again after 30 minutes. Migration `20261130025903_organization_purging_status` widens the status and due-date checks (added NOT VALID, then validated); rolling it back returns `purging` organizations to `pending_deletion`.
- Docs: server/docs/architecture/organization-deletion.md
