### Fixed: a scan task narrowed by a scope change says so on the run timeline

- When the scope changes while a scan task waits in the queue, the targets it may no longer scan are taken out before a sensor gets it. That used to show only in the server log. It is now a `changed` event with code `narrowed.scope` on the run timeline, which reads "2 targets of 5 left out before the task started: the scope changed while it was queued." A task limited to low-impact checks or web ports records `narrowed.clamped`. `GET /api/v1/scan-runs/{id}/events` returns `left_out` and `total` for these events.
- Docs: server/docs/architecture/active-probe-gate.md
