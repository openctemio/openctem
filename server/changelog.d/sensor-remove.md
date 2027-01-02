### Changed: pause or remove a sensor

- A sensor's menu offers Pause or Resume, Pair again and Remove. Disable and Revoke are no longer separate choices in the console.
- Remove asks once without typing, cancels the key at once and keeps findings and history.
- Removed sensors are listed only under the status filter "Removed", with when and by whom, and count in no total or limit. Delete for good is offered only there.
- The sensor list API leaves revoked sensors out unless `status=revoked` is asked for.
- `DELETE /api/v1/sensors/{id}?require_removed=true` refuses a sensor that is not revoked. Callers without the parameter keep the old behaviour for one release; revoke first, then delete.
- Deleting a revoked sensor no longer fails with a conflict.
- Upgrading adds two columns and needs no downtime. Sensors revoked earlier show no removal date or person.
- Docs: server/docs/architecture/sensors.md, server/docs/specs/sensor-remove.md
