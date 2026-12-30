### Security: SQL run from HTTP handlers is checked for a tenant predicate and may only shrink

- The by-id tenant check now also reads the SQL that HTTP handlers still run themselves: a statement that selects, updates or deletes a tenant-scoped row by id without a tenant_id predicate fails CI, with no allowlist for handlers.
- A shrink-only ratchet counts the statements each handler file runs; a new handler that runs SQL, or more SQL in an existing one, fails CI.
- Attacker profiles read and write through their own repository instead of the handler. A malformed profile id now answers 404 instead of a server error.
- Docs: server/tools/lint/tenantsql/README.md
