### Fixed: deleting an organization could fail on long-running installations

- Deleting an organization that had granted its own role through a team, used its own tool in a workflow, assigned a sensor to a proxy pool or kept the scope snapshot of a scan run could fail every time with a foreign key error, depending on the internal object numbers of the database, which grow with its age. The rows that refer to them are now released first, in the same transaction. Deleting a role, a tool or a proxy pool in use is refused as before.
- Docs: server/docs/architecture/asset-ports.md
