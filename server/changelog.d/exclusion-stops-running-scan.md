### Changed: a new exclusion also applies to scans that are already running

- A running job with a target that an exclusion now covers is stopped and goes back to the
  queue without that target. Other targets of the job are scanned again.
- A path exclusion now reaches web jobs that are already queued or running.
- Sensors are told to stop through the heartbeat. Results already found are kept and follow
  the existing rule for out-of-scope assets.
- A sensor that does not honour the stop finishes its run.
- Docs: server/docs/architecture/active-probe-gate.md ("Running jobs")
