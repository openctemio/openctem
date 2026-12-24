### Fixed: a sensor whose first pairing answer was lost can try again

- A sensor that starts with an enrollment token and does not receive the platform's answer may repeat that step with the same token. The repeat replaces its open request, counts no second use and does not extend the 10 minutes. Before, a single-use token was spent and the sensor needed a new one. The same key is required; any other key with a used token is refused as before.
- Approving or denying a request the sensor has replaced answers `409 PAIRING_REPLACED`: "The sensor asked again. Check the new code."
- Revoking an enrollment token closes the requests it opened that nobody approved yet.
- The audit log records a repeated start, and refused starts with a known token at most once per sensor key in 10 minutes, with a count of the others.
- Migration `20261223101500` adds the column `repeats` with a constant default to `sensor_pairings`; no table rewrite.
- Docs: server/docs/architecture/sensor-pairing.md, server/docs/rfcs/RFC-052-sensor-pairing-and-authorization.md
