### Fixed: a scan's jobs are created all at once, or not at all

- Running a scan now stores every job of the run (and its step) in one
  database transaction, in batches of up to 500 rows, instead of one insert
  per job. A failure part-way no longer leaves a run with only some of its
  jobs: the run holds none and ends failed with the reason. A workflow step's
  jobs are stored the same way, per step.
- The organization's scope exclusions are read once per run start instead of
  once per job, so "Run now" on a large zoned or range scan answers faster.
- Sensors are woken once per organization after the jobs are stored.
- No migration; no operator action.
- Docs: server/docs/architecture/job-dispatch.md
