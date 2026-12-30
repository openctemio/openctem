### Fixed: an organization's limit comes back after a temporary one

- A limit set with an end date replaced the limit before it, so the
  organization had no limit at all after that date. Now the earlier limit
  applies again on its own, also when the temporary one is changed or removed
  early. Setting a limit takes an optional `limit_after`, and the limits of an
  organization return `limit_after`, for administrators and for the
  organization itself.
- **Behaviour change:** giving a limit without an end date an end date used to
  end it on that date. Now it returns to the value before the change. To end it,
  send `limit_after: -1`.
- **Upgrade note:** migration `temporary_limits_keep_base` adds empty columns and
  a trigger, changes no row and needs no stop. What earlier temporary limits
  replaced is lost and is not guessed. After the upgrade open
  `GET /api/v1/admin/limits/without-previous`, and set a limit for every
  organization it lists: those whose temporary limit has ended have no
  administrator's limit today.
- Docs: server/docs/architecture/limits.md
