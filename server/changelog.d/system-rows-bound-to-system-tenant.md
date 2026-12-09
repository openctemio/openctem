### Fixed: starter scan profiles and workflows are shared only when the platform owns them

- A scan profile or scan workflow is shared with every organization only when it is marked as a starter (system) row and is owned by the platform's system tenant. An organization's own profile or workflow that carries the starter mark is treated as an ordinary row of that organization: only that organization lists, opens, runs, pins a version of or copies it. Platform starter profiles and workflows are unchanged.
- One shared database predicate is used by every query that shares these rows, and a repository lint rule refuses a new query that decides sharing by the mark alone.
- No migration, no data change; the API does not need to stop during the upgrade.
- Docs: server/tools/lint/tenantsql/README.md
