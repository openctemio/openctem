# Leaving a directory group takes back the role it gave

- Status: Agreed
- Design: none

## Problem

The identity provider decides who is in which group, and a SCIM group can give a role. When a person leaves that group
and is in no other role group, they keep the role. Today only an administrator is lowered, to member. Solved when
leaving a group in the directory takes back what the group gave, and nothing else.

## Requirements

- **R1.** A person who leaves the group that gives exactly their current role, and is in no other role group, becomes
  viewer. Leaving means: removed from the group, or the group is deleted or renamed to a name without a role.
- **R2.** A role that a different group still gives stays, at the highest of them. A role given by hand stays
  unless it is the same as the one the left group gives: nobody can tell the two apart. R5 is the exception.
- **R3.** An owner is never changed, so an organization never loses its last owner.
- **R4.** The upgrade changes nobody. The rule acts only when a group changes.
- **R5.** Administrators are lowered only when the owner configured an admin mapping, as today. Leaving the mapped admin
  group makes them viewer (today: member). An administrator who leaves another group without a role group left becomes
  member, as today.
- **R6.** The audit entry of the role change names the group that was left, the old role and the new role.

## Acceptance scenarios

1. **Leaves the group** (R1, R6): given Analysts gives member and a person is member through it, when the directory
   removes them, then they are viewer and the audit entry says Analysts, member, viewer.
2. **Still in another role group** (R2): then the role stays.
3. **Role given by hand** (R2): given a member in Engineering (gives no role), when they leave it, then still
   member. Given the same role by hand and by a group, when they leave the group, then viewer.
4. **Owner** (R3): given the only owner is in a mapped group, when they leave it, then still owner.
5. **Upgrade** (R4): given a member who left the group last month, when the version is installed, then still member.
6. **Administrator** (R5): leaves the mapped admin group, then viewer; without an owner-configured mapping, unchanged.

## Permissions and isolation

- Who: the identity provider with the organization's SCIM token; no new permission. Mappings are changed as today.
- Another organization: groups and members are read inside the token's organization only.
- What could be abused: a wrong group change lowers people. It is audited per person, adding them back restores the role.

## Data

No migration. No existing role changes.

## Interface

No new page or setting. The set-up guide and the release notes describe the behaviour change. The guide also says that
deleting or renaming a role group in the directory lowers everybody in it, each with an audit entry.

## Out of scope

- Lowering people when a mapping is edited or removed in the console.
- Restoring the role the person had before the group.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R5 | `internal/app/scim`: `TestReconcile_LeavingARoleGroupFallsBackToViewer`, `TestReconcile_AdminRoleNeedsOwnerConfiguredMapping` |
| R3 | `internal/app/scim`: `TestReconcile_OwnerIsNeverLoweredByLeavingAGroup` (the only owner; group named like the role, or mapped to admin, member or viewer; four ways out) |
| R4 | none: the rule runs only inside group changes (`reconcileUser` is reached only from them); no migration or startup step exists to test |
| R6 | `internal/app/scim`: `TestReconcile_LeftGroupIsPassedOnlyWhenItCausedTheChange`; `tests/integration` (real database): `TestSCIMGroups_LeavingGroupAuditNamesGroup_RealDB` (one entry with the group, old and new role, cleaned and bounded name; a manual change names no group) |
