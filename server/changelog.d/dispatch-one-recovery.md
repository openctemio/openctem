### Fixed: running scans survive a short platform outage

- After a deploy, a database failover or a stalled API process, the first recovery pass no longer re-queues every job whose sensor could not renew its lease while the platform was away. Leases that ran out within the last hour get one more lease instead (no dispatch attempt charged), and the sensor's next heartbeat renews them. A sensor that is really gone loses the job one lease later, as before. New metric `command_leases_extended_after_gap_total`.
- A sensor that does not report what it holds now renews only its running jobs; a claimed job that is never started returns to the queue after one lease.

### Removed: the two older SQL reapers of held commands

- Migration `20261221084056_drop_stuck_command_recovery_functions` drops `recover_stuck_platform_jobs` and `recover_stuck_tenant_commands`. The lease is the only recovery for held work: the platform-job sweep could take a job from a sensor that still held a live lease, and the tenant sweep matched only commands without a lease.
- **Upgrade note:** the migration gives any held command that has no lease (claimed before leases existed; expected none) an expired one, so the lease reaper takes it back on its next pass with one dispatch attempt.
- Docs: server/docs/architecture/job-dispatch.md
