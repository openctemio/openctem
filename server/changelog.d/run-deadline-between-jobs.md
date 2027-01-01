### Fixed: a sensor between two jobs no longer counts as missing

A run waiting for a sensor could be ended with "no sensor picked up this
run's work" when the only suitable sensor happened to be between two jobs. A
sensor of the organization that can take the work and took or finished a job
in the last 15 minutes now keeps the run waiting, within the 24 hour cap. A
sensor that is offline, or has been idle for longer, still ends the run as
before.

- Docs: server/docs/architecture/scan-lifecycle.md
