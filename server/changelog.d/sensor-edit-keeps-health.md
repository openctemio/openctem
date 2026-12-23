### Fixed: editing a sensor no longer writes an old health back

- An administrator's edit (rename, limits, activate) stored the health and the last-seen time it had
  read before. A heartbeat or an outage in between was undone until the next heartbeat or health
  check. The edit now leaves both alone; disabling or revoking a sensor still takes it offline.
- Docs: none (no guide describes what an edit stores)
