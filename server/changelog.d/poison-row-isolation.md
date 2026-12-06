### Fixed: one unreadable row no longer stops a background job or fails a whole list

- **Scheduled scans:** a scan whose saved step settings this release cannot read stopped the scheduler for
  every organization ("failed to list due scans"). The scheduler now leaves that scan out and takes it out
  of its schedule. The scan shows a missed run with the reason "its saved step settings could not be read".
  The scan still lists and opens. Its stored settings are never written over by another change (pausing it,
  for example), it cannot be run or activated, and an edit is refused until the unreadable settings are set
  again, so it never runs with default step settings or without the targets it leaves out. Other scans run
  as usual.
- **Sensor tasks:** a task addressed to one sensor whose sensor was removed while it held the task made
  the lease re-queue fail with a foreign-key error on every pass, so no expired lease of any organization
  was taken back. Such a task now expires and its scan run is told; no other sensor takes it. A sensor can
  no longer claim an expired task by its id.
- **Lists that read stored JSON:**
  - An AI use case setting that cannot be read is off with public data only (never the default), instead
    of failing the organization's AI settings.
  - Import history shows unreadable stored detail as a `receipt_detail_unreadable` entry instead of a 500.
  - A bug-bounty program whose pending scope change cannot be read lists without the pending change, so
    nobody can accept an empty scope. A stored scope item that cannot be read is left out of the program's
    item list (its scope entries are kept). The next sync fetches both again. Each case is logged.
  - A scan approval request that cannot be read is shown as expired, and logged: it cannot be approved, and
    no run relies on it.
- **Scan windows:** a window policy whose saved windows, selector or one-off dates cannot be read is
  listed instead of failing the organization's policy list and previews. It fails closed: such an allow
  window is never open and such a blackout is always in force, for every target. It cannot be edited in
  place (that would store its windows empty); create it again and delete the unreadable one.
- **Tag edits:** when the tag rules cannot be read, the refusal ("try again") is now logged with its cause.
  The refusal itself stays: a rule that cannot be read may govern the tag.
- Docs: server/docs/architecture/scan-lifecycle.md
