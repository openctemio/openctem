### Fixed: AI connections that can no longer be used are no longer listed

- A connection whose application has no token left to use is left out of your list, the administrator's list and the
  console counts, instead of showing until it ends weeks later.
- Nothing is disconnected: its history and audit entries stay.
- No migration.

Docs: `server/docs/architecture/mcp-authorization.md`
