### Fixed: a deep job queue no longer slows down claiming

- A sensor's poll, claim and heartbeat doorbell read a bounded part of the organization's pending jobs through an index instead of checking and sorting all of them. With 100,000 jobs waiting, a poll took more than ten seconds; it now takes about as long as with 1,000. Priorities, lanes, round-robin across runs and all claim checks are unchanged.
- A job behind many jobs that cannot run now (busy hosts, refusals) is still reached within minutes, also while more such jobs keep arriving: each check goes on where the last one stopped, for a bounded time.
- A sensor with free slots is no longer told to check less often because the check was slow, as long as that check has not looked at every waiting job.
- Claiming a job by id no longer slows down right after a large batch of new jobs arrives (in a test, one claim behind 12,000 new jobs took 81 seconds before this change; the whole test now runs in 7).
- Upgrade: two indexes on `commands` are built without blocking writes. No data changes.
- Docs: server/docs/architecture/job-dispatch.md, server/docs/architecture/sensors.md
