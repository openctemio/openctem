### Changed: the API names two built-in roles `remediator` and `remediation_lead`

- **API and SCIM answers:** the keys of the built-in roles Remediator and Remediation lead are now `remediator` and `remediation_lead`. They were `fixer` and `fix_lead`. This covers members and member counts, invitations, organizations of a person, single sign-on and SAML defaults, verified domains, join requests, SCIM group mappings, role templates and scan approval rules. A script that compares these values needs the new ones.
- **Audit log:** entries written from this version on hold the new keys, in the API and in CSV and JSON Lines exports. Entries written before keep the old ones. A search or an alert in another system that matches `fixer` or `fix_lead` needs both.
- A single sign-on change that waits for an owner's approval gives the new key in its answer, and the "Requested by" condition of a scan approval rule shows the role's name. Both gave the old key.
- Requests may still send the old keys. Nobody's role, permissions or session changes, and the values stored in the database stay as they are. The upgrade widens one check on the join request table, without blocking writes.
- The four keys are reserved: a new custom role cannot take them. An organization's own role that already has one keeps it.
- A browser tab left open during the upgrade may show the key instead of the role's name until it reloads.
- Docs: server/docs/specs/role-keys.md
