### Fixed: shared sensors do their work again

- The platform no longer offers sensor protocol v3 to a shared sensor, which v3 refuses by design.
  A shared sensor took the offer, was refused and then sent nothing but its heartbeat: it looked
  online but fetched no job and no lookup. It now stays on protocol v2. This also repairs shared
  sensors that are already installed, without an update or a setting on the sensor.
- Docs: server/docs/architecture/sensor-transport-v3.md
