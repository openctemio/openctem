### Behaviour change: custom templates in sensor jobs are on by default

- The organization switch "Custom templates" (Settings > Scanning > Sensor
  job safety; `allow_sensor_custom_templates`) is on for new organizations,
  and migration `custom_templates_never_chosen` turns it on for existing
  organizations that never turned it off. Scans that use the organization's
  own templates are no longer refused. Templates stay signed, recorded in the
  signer's ledger and bound by the tier ceiling; a sensor's own host policy
  still decides on the host.
- The migration reads the audit log once: an organization with an audit
  entry `sensor.opt_in_changed` for this switch with `to = false` (someone
  turned it off) keeps it off; organizations with empty settings already read
  the default. It writes no audit entry, runs in batches of 500, is safe to
  run again; its down changes nothing. The API does not need to stop.
- Out-of-band callbacks (`allow_sensor_interactsh`) stay off by default.
- The security overview no longer warns about custom templates being on.
- **Upgrade note:** **production needs the owner's approval before this
  migration runs there** (data migration of organization settings). After it,
  organizations that never turned custom templates off may run scans with
  their own templates. To keep them off: Settings > Scanning > Sensor job
  safety, turn "Custom templates" off.
- Docs: server/docs/architecture/sensors.md
