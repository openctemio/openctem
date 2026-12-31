### Fixed: a feed relay sensor is recognised as one

- The platform dropped the `feed.relay@1` capability a relay sensor reports, so no relay could be
  chosen in Feed delivery, a relay token never set one up and the sensor's requests for work were
  refused. The same applied to the `analyze.*` capabilities of an analysis sensor.
- A relay that was retired or deleted can be unticked in Feed delivery and no longer blocks saving.
- `./openctem relay-command` prints the published address, including a port other than 443.
- **Upgrade note:** no action. A relay that is already enrolled works from its next heartbeat. One
  whose token expired more than 24 hours earlier is listed in Feed delivery: tick it and save.
- **Upgrade note:** if you added a `feed.relay@1` row to the `capabilities` table as a temporary
  measure, it does no harm; you can delete it with
  `DELETE FROM capabilities WHERE name='feed.relay@1' AND tenant_id IS NULL;`.
- Docs: https://docs.openctem.io/operations/feed-relay-guide/
