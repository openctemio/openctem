### Changed: "Was this us?" also answers for hosts that did not respond

- The traffic lookup now also reads the target list of the scan jobs that ran at that time, so it answers for a host that did not respond, and for running, failed and canceled jobs: "Probably us", with the job, its sensor and the sensor's address.
- The lookup says "not recorded" also when a sensor took a job at that time and gave it back, for example after a restart: what that sensor sent is not known. A job that a sensor refused does not count.
- `GET /api/v1/scan-runs/lookup`: `answer` can be `likely`, a match can be `job` (with `job_status`), `unplaced_tasks` counts the tasks that may have included the host, and `incomplete` says that the time holds more tasks than one lookup reads.
- Docs: server/docs/architecture/scan-run-log.md
