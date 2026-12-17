### Behaviour change: a scan asking for out-of-band callbacks is no longer refused

- While an organization has out-of-band callbacks (interactsh) turned off,
  a scan create or update that asks for them (`allow_interactsh` in
  `scanner_config`) is saved instead of refused with
  `SENSOR_OPT_IN_DISABLED`. The option is kept as the author saved it, and
  every run removes it and says so in the run's warnings, as runs of
  existing scans already did.
- `POST /api/v1/commands` no longer refuses a scan payload asking for
  out-of-band callbacks: the option is removed from `config` and
  `scanner_config`, the response lists what was removed in `notices`, and
  the `command.created` audit entry records it.
- Unchanged: the callbacks themselves stay off until an owner turns them on
  (target data would go to a callback server), no job carrying them is ever
  dispatched while the switch is off, and custom templates are still
  refused while their switch is off. An unreadable setting still refuses.
- **Upgrade note:** nothing to do. Scans and commands that used to be
  refused for `allow_interactsh` are now accepted and run without
  out-of-band callbacks, with a warning on each run. To let them use
  callbacks, an owner turns on Settings > Security > Sensor opt-ins >
  "Out-of-band callbacks" (`allow_sensor_interactsh`).
- Docs: server/docs/architecture/sensors.md
