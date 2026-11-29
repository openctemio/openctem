### Fixed: scope entries a CI trust adds, proves or retires are audited

- A scope entry created by a CI trust, put into effect by its first verified pipeline run, or retired with its trust is now recorded in the audit log as a scope entry change (`scope_target.created`, `scope_target.activated`, `scope_target.deleted`, actor `system`), with the trust, the person who saved it and the entry's status. Before, only the trust's own update event mentioned it, and the activation by a run was not recorded at all.
- Docs: server/docs/rfcs/RFC-054-scope-model.md (section 17.2, Audit)
