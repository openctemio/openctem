### Fixed: a sensor gets private-network jobs again once its host allows them

- When the host's owner allows private networks, the sensor is offered again the jobs it had refused only because they were not allowed. A job it refused for any other reason stays with other sensors. Each refusal still counts toward the job's limit.
- The readiness list gives the host the right step: a command for a sensor that sees the host's `/etc/openctem`, the environment setting for the others.
- Docs: server/docs/architecture/sensor-readiness.md
