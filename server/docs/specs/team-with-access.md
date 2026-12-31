# A team is created with its access

- Status: Done
- Design: [authorization matrix, team access presets](../architecture/authorization-matrix.md#team-access-presets-rfc-127)

## Problem

Creating a team with an access level was two requests: create, then set the
access. The second was refused for every administrator who is not the owner
(the first had made them a member, and a member may not change their team's
access), and a refused or cancelled confirmation left a team without the access
that was chosen.

## Requirements

- **R1.** `POST /api/v1/groups` accepts `access` (presets and scope mode) and
  `members`, and writes the team, its managed roles and its members in one
  transaction.
- **R2.** Every rule is checked before the first write. A refusal, the recent
  confirmation included, leaves nothing behind.
- **R3.** `access` asks what setting a team's access asks: `team:roles:assign`,
  the grant ceiling, the owner for elevated access, and step-up. `members` asks
  `team:groups:members` and each member passes the check of adding them later.
- **R4.** The creator is not put into a team that carries access unless they are
  the organization's owner. Listing oneself in `members` passes the same check
  as adding oneself later, so nobody raises their own access.
- **R5.** A request without `access` and `members` behaves as before.
- **R6.** The create form sends one request and stays open until the team
  exists.

## Acceptance scenarios

1. **Administrator creates a team with access** (R1, R4)
   - Given an administrator who is not the owner
   - When they create a team with the Security analyst preset
   - Then the team carries the preset and has no members
2. **No recent confirmation** (R2, R3)
   - Given an organization that asks for step-up on sensitive actions
   - When the confirmation is refused or cancelled
   - Then there is no team, and the form keeps what was chosen
3. **A member who may not** (R2, R3)
   - When the list holds the caller themselves (not the owner), a person above
     the caller's grants, a person outside the organization on an all-assets
     team, or somebody who is not a member of the organization
   - Then the call is refused and there is no team

## Permissions and isolation

- Who may do it: `team:groups:write`, plus R3 for `access` and `members`.
- Data scope: unchanged; a new team holds no assets.
- Another organization: a user of another organization in `members` is 404.
- What could be abused, and what stops it: handing out access through the
  create route instead of the gated access route. The same permissions, grant
  rules and step-up apply, before any write.
- Audit: group created, each role bound, the access set, each member added.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: at most 100 members in one request.

## Interface

`access: {presets, scope_mode}` and `members: [{user_id, role, expires_at,
expiry_reason}]` on `POST /api/v1/groups`. The create team form sends `access`.

## Out of scope

- Assets and scope rules in the same request.
- A member picker in the create form.

## Open questions

| Question | Answer |
|---|---|
| Is the owner still added to a team that carries access? | Yes, as before. |

## Tests

| Requirement | Test |
|---|---|
| R1, R4 | `routes.TestCreateTeamWithAccess_AdminWhoIsNotOwner`, `_OwnerAndMembers`, `_OneTransaction` |
| R2, R3 | `routes.TestCreateTeamWithAccess_RefusedWritesNothing`, `routes.TestCreateTeamWithAccess_OwnerOnlyRefusalIsAboutTheNewTeam`, `routes.TestCreateTeamWithMembers_AsksWhatAddingThemAsks`, `routes.TestGroupCreateRoute_AccessAndMembersAreGated` |
| R5 | `routes.TestGroupCreateRoute_AccessAndMembersAreGated`, `unit.TestGroupService*` |
| R6 | `web/e2e/specs/team-create-access.spec.ts` |
