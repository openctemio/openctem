### Fixed: claiming a job by id stays fast right after a burst of new jobs

- A sensor's claim by id no longer slows down when many jobs were queued a moment before and the database has not counted them yet. In a test with 6,000 new jobs one claim took 21 seconds, and asking again for a job another sensor already held took 13; both now take a few milliseconds. Behind 12,000 new jobs a claim took 81 seconds and could run into the database's statement limit.
- The claim still checks the organization, the job's state and every claim gate; a job held by another sensor or of another organization is never claimed.
- Docs: server/docs/architecture/job-dispatch.md
