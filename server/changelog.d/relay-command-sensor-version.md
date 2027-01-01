### Fixed: `./openctem relay-command` runs the current sensor release by default

- Without `SENSOR_VERSION` in `.env`, the printed block used an older relay image than the rest of the deployment. The default now follows `versions.yaml`, like the compose files.
- Docs: none (default value only, no page names it)
