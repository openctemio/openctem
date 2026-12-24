### Fixed: scheduled scans are shared between API replicas and none is lost when one stops

- Each API replica takes only as many due scans as it can start (8 at a time), one organization after another, so a second replica shares the load and an organization with many due scans no longer holds up the others.
- A scheduled time is moved on only after its run, its refusal or its skip is stored. If a replica stops in between, another one takes over within about 8 minutes. A scheduled time never starts two runs.
- A scan that waited because the scheduler was busy now runs late instead of being marked missed. Times that passed while the platform was down or the organization was suspended are still recorded as missed.
- A scheduled start that fails for an internal reason is tried again up to 5 times with growing pauses, then shown as a blocked run ("SCHEDULED_START_FAILED"). Other scans go on meanwhile.
- New metric `scan_schedule_start_delay_seconds`; `scan_schedule_outcomes_total` has the new outcome `retry`.
- Upgrade: migrations 20261223090101, 20261223090102 and 20261223090103 add three columns to `scans`, one to `tenants` and an index built without blocking writes. They change no data and the API can keep running.
- Docs: server/docs/architecture/scan-lifecycle.md, server/docs/architecture/job-dispatch.md
