### Fixed: a certificate past its end date is no longer "expiring soon"

- A daily step judges the stored end date of every open "certificate expiring"
  exposure. Once the date has passed, it becomes "certificate expired", with a
  note to check it again, even when the host was not scanned since.
- When a newer certificate was seen for the host, the old exposure is resolved
  and nothing new is raised.
- Certificates of out-of-scope assets are left out: nothing is raised or
  changed for them until the asset is in scope again.

Docs: server/docs/architecture/easm.md
