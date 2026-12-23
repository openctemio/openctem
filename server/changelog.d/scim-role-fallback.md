### Behaviour change: leaving a directory group takes back the role it gave

- A person removed from the SCIM group that gave their role, and in no other role group, now falls back to viewer. Before, only administrators were lowered, to member. The change applies from the next group change; nobody's role changes at the upgrade.
- An administrator who leaves the mapped admin group now becomes viewer, not member.
- The audit entry of that role change (`member.role_changed`) names the group that was left (`scim_group_left`), next to the old and new role; the name is cleaned and bounded.
- A role given by hand stays unless it is the same as the one the group gives, a role another group still gives stays, and the owner is never changed.
- Docs: server/docs/how-to/configure-scim-provisioning.md
