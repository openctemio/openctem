### Fixed: turning blocking on for one repository no longer makes the other repositories of the organization block

- Before, the first enforce verdict of one repository (or business unit) switched the built-in CI gate mode of the whole organization to enforce for good, so repositories nobody had switched started failing merges. Now a repository's or business unit's policy affects only its own scope, and the built-in mode stays warn.
- The only organizations that keep the built-in enforce mode are those the gate had already judged in enforce mode under the built-in policy before 2026-12-18 UTC. That set is decided once per organization from runs created before that date, stored on the tenant (new column `tenants.ci_builtin_enforce`, empty until first read), and never grows.
- The gate no longer reads all of an organization's runs on every evaluation: it reads one tenant row. The one-time decision is a bounded read through the existing tenant/created index. Migration `20261220063941_tenants_ci_builtin_enforce` only adds a nullable column (no data change, no backfill).
- Docs: server/docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md (section 10)
