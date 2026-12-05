### Added: a CI connection can set its own runs-per-hour limit

- A pipeline may start at most 300 runs an hour (every job is a run), which a busy monorepo with many scan jobs per merge request can reach; its jobs were then refused. A trust configuration now sets its own limit with `rules.max_runs_per_hour` (10 to 5,000; 0 keeps 300), and the refusal tells the job the limit in force and how to raise it. No migration: the value lives in the configuration's rules.
- Docs: server/docs/how-to/gitlab-ci.md (Budgets), server/docs/architecture/ci-runner-identity.md.
