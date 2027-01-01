### Fixed: a sensor that is gone is no longer silent

- A sensor silent for more than 24 hours gives the organization's owners and
  administrators one in-app notice, with or without a channel, naming the checks
  it paused, and one when it is heard again. Disabled and revoked sensors and CI
  runners raise nothing.
- Platform administrators get the counts only, without organization names.
- New channels deliver `sensor.offline` and `sla_warning` by default.
- Migrations `sensor_silent_marks` and `offline_and_sla_warning_defaults`.
- **Upgrade note:** channels with an event list you edited, or created with some
  modules switched off, keep their list; add the two events there if you want
  them. Sensors already silent give one notice per organization.
- Docs: server/docs/operations/monitoring.md
