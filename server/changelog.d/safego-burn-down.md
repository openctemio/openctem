### Fixed: more background work recovers from a panic instead of stopping the API

- Forty more goroutines started on request, sensor, ingest and worker paths now run through the shared panic recovery: the security and approval e-mails, the follow-up work after an asset or asset group change, workflow dispatch and runs, the external attack surface sweeps, the ingest name probe and ingest worker, the shared-sensor name check, the scope effects pass, feed sync runs, the web socket pumps and the single-port TLS handshake. A panic there is logged once with the task name, its ids and the stack, counted in `openctem_panics_recovered_total{where=<task>}`, and the process keeps running.
- A panicking lookup in the shared-sensor name check fails the check, as a resolver error does. A panicking ingest lease renewal cancels the job, which is retried. A panicking scope effects pass leaves the organization free for the next pass.
- The allowlist of go statements without recovery is 40 statements shorter.
- **Upgrade note:** none.
- Docs: server/docs/operations/monitoring.md
