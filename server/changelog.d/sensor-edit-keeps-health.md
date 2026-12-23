### Fixed: editing a sensor no longer writes old reported values back

- An administrator's edit (rename, limits, activate, disable, revoke) also stored what the sensor had
  reported before: health, last seen, version, host name, address, region, load and totals. A heartbeat
  in between was undone, or a total lowered. An edit now stores only what an administrator may change;
  disabling or revoking a sensor still takes it offline.
- Docs: none (no guide describes what an edit stores)
