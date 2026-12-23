### Added: install a sensor with one command

- `GET /api/v1/sensors/install-templates` returns `command`, a one-line install command for a Docker host, and `join`, the join value every install format now carries as `SENSOR_JOIN`. The value names your organization and the platform's public fingerprints. It holds no secret and can be reused for any number of hosts. A sensor started with it can be approved only by that organization, also on an installation with several organizations.
- Both need sensor v0.45.0, now the platform's built-in sensor release. Sensors that already run keep working as they are, and so do commands and pairing codes you already have.
- The command pipes a script printed by the sensor image to a shell on the host. An organization that does not allow this turns it off with `short_install_allowed: false` in `PUT /api/v1/sensors/identity-policy`.
- The approval screen's data says when the host runs a sensor release older than the platform supports (`min_sensor_version`).
- Migration `20261223021501` adds a column with a constant default to `tenants`; no table rewrite.
- Docs: server/docs/architecture/sensor-pairing.md, server/docs/architecture/step-up-reauth.md

### Changed: approving a sensor opens the re-authentication window

- The code or password given to approve a sensor counts as a re-authentication of that session for 10 minutes, like the same proof given in the re-authentication dialog. Allowing active scanning right after an approval no longer asks a second time.
- Docs: server/docs/architecture/step-up-reauth.md
