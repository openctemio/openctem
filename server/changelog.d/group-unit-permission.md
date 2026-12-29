### Changed: the business unit of an asset group needs the permission to manage priority rules

- A business unit sets the criticality of its assets and so the priority of their findings. Setting, changing or clearing the unit of an asset group, and deleting a group that has one, now needs `ctem:priority_rules:write`, as adding an asset to a unit already does.
- Upgrade: the built-in Member role, and any custom role with `assets:groups:write` or `assets:groups:delete` but without `ctem:priority_rules:write`, can no longer set, change or clear the business unit of a group, nor delete a group linked to one. They still edit every other field and the assets of a group, and existing links stay. Owners and administrators lose nothing. Give people who should do this a custom role with the permission.
- Docs: server/docs/architecture/authorization-matrix.md, server/docs/specs/group-unit-permission.md
