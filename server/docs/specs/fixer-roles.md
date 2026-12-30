# Remediator and Remediation lead roles

- Status: Agreed
- Design: none

## Problem

Developers and system owners fix findings, but no built-in role fits them:
Viewer can only read, Member can change far more than a fixer needs, and a
custom role must be built first. Solved when an administrator can invite a
developer as Remediator and that person can do their work and nothing else.

## Requirements

- **R1.** Two built-in team roles exist: **Remediator** and **Remediation lead**. They are
  chosen like any team role: for a member, in an invitation, in a directory
  group mapping.
- **R2.** A Remediator reads findings, assets, components, vulnerabilities, tasks and
  SLA in their data scope; comments; starts and claims their own fix; asks for a
  decision. The permission list is pinned by a test.
- **R3.** A Remediator never closes, verifies, approves, dismisses, re-scores, tags,
  assigns, exports or deletes a finding, and has no access to scans, sensors,
  integrations, members or settings.
- **R4.** A Remediation lead does the same, and also assigns findings and plans tasks in
  their data scope. Assigning never lets someone see a finding they could not
  already open.
- **R5.** New permission `findings:request`: ask for a false positive or a risk
  acceptance, and remind about or withdraw one's own request. `findings:write`
  includes it. It never decides anything.
- **R6.** `findings:fix_apply` alone allows two status moves on one's own
  finding: confirmed to in progress, and in progress to fix applied with a note.
  The same holds for a custom role that has it without `findings:status`,
  whatever else the role carries. Bulk status changes need `findings:status`,
  and no AI tool changes a status.
- **R7.** A Remediator sees what the platform's data scope gives them: findings
  assigned to them, every finding on an asset they or their team own (also one
  assigned to someone else), and the findings of a task they or their team own.
  Anything else answers 404.
- **R8.** Remediator can be the default role of an SSO provider (OIDC, SAML) and of a
  verified domain. The default stays Viewer. Remediation lead and Administrator cannot
  be a default.
- **R9.** No existing member, invitation, mapping or default changes.
- **R10.** Someone without dashboards lands on My work after sign-in.
- **R11.** A finding assigned to a team is visible to that team's active members,
  whatever their role, even when the team does not hold its asset. It opens
  neither the asset nor its other findings, and a private program's asset stays
  hidden. Shipped as its own pull request with the queries measured.

## Acceptance scenarios

1. **Own work** (R2, R6)
   - Given a Remediator assigned a confirmed finding
   - When they start the fix, then mark it applied with a note
   - Then both moves succeed and the timeline names them and the note
2. **Not theirs** (R6)
   - Given a finding in their data scope that nobody made theirs
   - When they start the fix
   - Then it is refused and the finding does not change
3. **Verdicts** (R3)
   - When a Remediator calls verify, severity, assign, duplicate, tags, bulk status or
     delete
   - Then each answers 403 and nothing changes
4. **Status route** (R6)
   - When a Remediator sets resolved, false positive, accepted, duplicate or new
   - Then each is refused
5. **Another team** (R7)
   - When a Remediator opens, moves or requests a decision on another team's finding
   - Then the answer is 404, never 403
6. **Request** (R5)
   - When a Remediator asks for a false positive
   - Then the request waits, the finding does not move, and approving it as the
     same person answers 403, whatever approval level the organization chose
7. **First sign-in** (R8)
   - Given an SSO provider whose default role is Remediator
   - When a new person signs in
   - Then they hold exactly Remediator from the first moment, never Viewer in between
8. **Upgrade** (R9)
   - Given an organization with members on every role
   - When the migration runs
   - Then every member keeps their role
   - And a custom role the organization already calls `fixer` or `fix_lead`
     keeps its permissions and holders, stays editable, and is listed next to
     the built-in one (`is_system` tells them apart)

9. **Assigned to a team** (R11)
   - Given a finding assigned to a team that does not hold its asset
   - When an active member opens it, its asset, and another finding of that asset
   - Then the finding opens, and the other two answer 404
   - And someone outside the team, or whose membership ended, gets 404 for all

## Permissions and isolation

- Who may give the roles: whoever may change team roles today, never above their
  own grants. An outside member capped at Viewer cannot get them.
- Data scope: neither role has full data access.
- Another organization: 404.
- Abuse: a hostile identity provider can create at most the default role; the
  status route is opened wider, so the transition engine, not the route, refuses
  every other move, and scenario 4 covers each target.
- Audit: role changes as today; status moves and requests on the finding's
  timeline with the person and the reason.

## Data

- Migration: two roles, one permission and its grants; role checks on five
  tables widened without blocking writes and validated in a second migration;
  the effective-role view knows the two roles.
- Existing data: unchanged. Owner, Administrator and Member gain
  `findings:request`, which `findings:write` already allowed them. Rolling back
  turns the two roles into Viewer.
- Size: role tables only.

## Interface

- Names: "Remediator" and "Remediation lead"; the console shows both in English and Vietnamese.
- Pickers: member role, invitation, directory groups, join requests, verified
  domain, SSO providers in the console.
- When someone's directory groups give several roles, the order is
  Administrator, Member, Remediation lead, Remediator, Viewer.

## Out of scope

- Seat counting of Remediators.
- Questions, "Not my team", "Mitigated for now": separate specs.
- AI applications a Remediator connects: `propose_finding_status` keeps asking for `findings:write`, so they cannot file a request yet. The person can, in the console.

## Open questions

| Question | Answer |
|---|---|
| Q1. Does "theirs" include every finding on an asset they or their team own, even one assigned to someone else? | Yes, the platform's data scope (R7). |
| Q2. A finding assigned to a team, on an asset the team does not hold, is hidden from that team today. Should its active members see that one finding? | Yes, for every role, as a separate measured pull request (R11). |

## Tests

| Requirement | Test |
|---|---|
| R2, R3, R4 | `pkg/domain/permission` `TestFixerRoles_AreBounded`; `tests/authzmatrix` (fixer, fix-lead) |
| R3, R6, R7 | `internal/infra/http/routes` `TestFixerRole_DB` |
| R6 (custom roles, bulk, AI tools) | `internal/infra/http/routes` `TestFixApplyWithoutStatus_StartsAndClaimsOnly_DB`; `internal/server` `TestMCP_FixApplyAloneMovesNoFinding` |
| R5 | `internal/infra/http/routes` `TestFixerRole_RequestsNeverDecides_DB` |
| R6 | `pkg/domain/vulnerability` `TestTransition_StartFixWithFixApplyOnly` |
| R1 | `internal/infra/postgres` `TestCreateMembership_FixerHoldsOnlyFixer_DB`; `internal/app/accesscontrol` `TestMembershipRoleForRoleIDs` (invitation); `internal/app/scim` `TestGroupMapping_FixerAndFixLead` |
| R8 | `internal/app/auth` `TestJITMembershipRole_LeastPrivilegeDefault`, `TestSAMLDefaultRole`; `tests/unit` `TestSSOService_CreateProvider_ValidDefaultRoles`, `..._InvalidDefaultRole`; `pkg/domain/verifieddomain` `TestDomainRoles_FixerYesFixLeadNo` |
| R9 | `tests/integration` `TestMigrationFixerRoles_ChangesNobody`, `TestMigrationFixerRoles_KeepsCustomRolesOfTheSameName` |
| R10 | `web/src/components/__tests__/route-guard.test.tsx` |
| R11 | with its pull request |
