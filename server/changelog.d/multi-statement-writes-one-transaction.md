### Fixed: multi-statement saves are stored all or nothing

- Saving an automation (create, a graph save that replaces its nodes and edges, delete) writes the row, nodes and edges in one transaction: a failure part way leaves the previous graph intact instead of a half-built or emptied one.
- Cloning a scan workflow stores the copy and its steps in one transaction; a failed clone no longer leaves a copy without steps.
- Removing a member deletes the membership and the member's roles in that organization together, and reports a failure to remove the roles instead of ignoring it.
- Linking assets or findings to a compensating control, and attacker profiles to a CTEM cycle, writes every requested link in one statement, still only for rows of the caller's organization.
- Docs: server/docs/architecture/automations.md, server/docs/development/testing.md
