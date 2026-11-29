### Fixed: the sensor control stream refuses a shared sensor itself

- The sensor protocol v3 control stream (Subscribe) now refuses a shared sensor, which has no tenant, with
  PermissionDenied in its own handler as well as in the identity interceptor. This hardens the code: today the
  interceptor already refuses such a sensor first. Without the check, a change to the interceptor order would
  turn the open into a server error.
- Docs: none (no behaviour change; RFC-059 T11 already states that v3 refuses a tenant-less sensor)
