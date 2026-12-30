### Behaviour change: an organization's log no longer names platform administrators

- An organization reads "Platform administrator" for everything an administrator
  of the platform did, sign-in, first owner, audit chain and console pages
  included, and for entries from before the upgrade. Entries of support access
  keep the administrator's name, because an owner chose that person. The e-mail
  address, id, network address and browser are left out of the list, the detail,
  the export, the API, the sensor timeline and the security overview, and searching
  for them finds nothing. E-mails and notifications about these events do not name
  the person. The platform's own log still does.
- **Upgrade note:** a program that collects this log through the API or the export
  now gets `platform-admin` as `actor_email` and no `actor_id` or address for these
  entries. `actor_name` is new, the last column of the CSV, and is filled in for
  support sessions. Rules that match `platform-admin:`, `console:` or `support:` have to
  match `platform-admin` and the action. Stored entries and the hash chain do not
  change.
- **Upgrade note:** the search of the audit log gets a new index, built while the
  platform keeps working: about 25 seconds and 11 MB for a million entries. The older
  one is dropped afterwards. A server of the earlier version that still runs then
  searches more slowly. If the update is cut off while it builds the index, start it
  again: it removes the unfinished `idx_audit_logs_words` and builds it once more. If
  it says that PostgreSQL still builds that index, wait for the end of that first. If
  it stops at migration 20261230014503, it was cut off while it dropped the older
  index: run `openctem-migrate force -1`, then start the update again.
- Docs: server/docs/architecture/platform-console.md
