# The business unit of an asset group needs the permission for priority inputs

- Status: Agreed
- Design: none

## Problem

An asset group linked to a business unit makes its assets members of the unit,
and the unit sets their effective criticality and so the priority of their
findings. Adding an asset to a unit directly needs `ctem:priority_rules:write`.
Linking a group does the same for all its assets and needed only the permission
to edit groups.

## Requirements

- **R1.** Setting, changing or clearing the business unit of an asset group needs
  `ctem:priority_rules:write` besides the group permission, when a link the person can
  see would appear, change or go. Deleting a linked group needs it too.
- **R2.** Without it the answer is 403 and nothing of the request is stored.
- **R3.** A person learns nothing about a unit they cannot see: typing its name, or
  editing a group linked to it, answers as before. The save then leaves the link as
  it is.
- **R4.** Every other field of the group saves without the permission, also when the
  form sends the unit back unchanged. Such a save never makes a link.
- **R5.** Adding and removing assets of a linked group keeps the group permission: who
  linked the group decided that its members belong to the unit.
- **R6.** In the group form the unit is read-only for a person without the permission,
  with one sentence that says why.

## Acceptance scenarios

1. **Refused** (R1, R2)
   - Given a person who may edit groups and lacks the permission
   - When they create a group with a unit they see, set, change or clear the unit of a group, or delete a linked group, alone or in bulk
   - Then each is refused and the group and its link are as before
2. **The rest saves** (R4)
   - Given the same person and a group linked to a unit
   - When they change its description and send the unit back unchanged
   - Then it is stored and the link stays
3. **A name that became a unit** (R4)
   - Given a group whose text matches no unit, and a unit created later with that name
   - When the same person changes the description
   - Then no link appears
4. **Hidden** (R3)
   - Given a person with a limited data scope who cannot see a unit
   - When they type its name, or edit or delete an empty group linked to it
   - Then the answer is the one for an unknown name, and typing makes no link
5. **Allowed** (R1)
   - Given a person with both permissions
   - Then all of it works as before

## Permissions and isolation

- Who may do it: the group permissions, and `ctem:priority_rules:write` for the link. Of
  the built-in roles owners and administrators hold both; members may edit groups and
  lose this part, as they already cannot add an asset to a unit.
- Data scope: see R3.
- Another organization: 404, as before.
- What could be abused: raising or lowering the priority of findings through a group.
  The check runs before the save, and a save without the permission does not write
  the link column at all, so a unit that appears in between is not linked.
- Audit: the group change is recorded with its values before and after, as before.

## Data

- Migration: none. Links that exist stay.

## Interface

- The unit in the group form: "You need the permission to manage
  priority rules to change this."

## Out of scope

- An import: asset groups have none, and a bulk change has no field for the unit.
- The criticality of the group itself, which is not a priority input.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4, R5 | `internal/infra/http/routes` TestGroupUnitNeedsPriorityPermission |
| R3 | `internal/infra/http/routes` TestGroupUnitPermissionHidesUnits |
| R6 | `web/src/features/asset-groups/components/__tests__/business-unit-field.test.tsx` |
