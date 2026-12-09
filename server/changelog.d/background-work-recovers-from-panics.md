### Fixed: a panic in background work no longer stops the server
- Work started after a sensor reports a finished or failed job, the bulk change by filter, sign-up, password reset and verification e-mails, security notice e-mails and the admin audit writes now run under the shared recovery helper: a panic is logged with its stack and counted, and the server keeps running.
- The notification outbox, scan scheduler, command expiry, sensor liveness writer, job notifications and cache invalidation loops recover per tick: one failing tick is logged and the next one runs.
- A new test fails on any goroutine started outside the helper; the remaining older sites are listed in an allowlist that may only shrink.
- Docs: none (internal reliability change)
