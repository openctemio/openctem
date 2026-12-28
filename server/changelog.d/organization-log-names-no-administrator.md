### Behaviour change: an organization's log no longer names platform administrators

- An organization reads "Platform administrator" for everything an administrator
  of the platform did, sign-in, first owner, audit chain, console pages and
  support sessions included, and for entries from before the upgrade. The e-mail
  address, id, network address and browser are left out of the list, the detail,
  the export, the API, the sensor timeline and the security overview, and searching
  for them finds nothing. E-mails and notifications about these events do not name
  the person either. The platform's own log still does.
- **Upgrade note:** a program that collects this log through the API or the export
  now gets `platform-admin` as `actor_email` and no `actor_id` or address for these
  entries. Rules that match `platform-admin:`, `console:` or `support:` have to
  match `platform-admin` and the action. Stored entries and the hash chain do not
  change.
- Docs: server/docs/architecture/platform-console.md
