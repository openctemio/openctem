# Role templates

- Status: Agreed
- Design: extends [RFC-095](../rfcs/RFC-095-role-templates-and-invitations.md) (role templates) and [RFC-127](../rfcs/RFC-127-team-access-presets.md) (team access)

## Problem

Someone who creates a role, or chooses what a team may do, gets 19 templates at
once, in English only. Several cannot be told apart, some give no more than a
built-in role, and two promise work they cannot do: "Vulnerability manager"
cannot open the assignment rules, and "Sensor operator" cannot restart a sensor.
A template cannot be dropped either: a team that carries an id missing from the
catalog can no longer save its access. A team that approves risk on chosen assets
approves nothing, because the link that lets it see an asset also makes it
responsible for that asset.

It is solved when a person chooses between a few templates that each do what they
say, an approval team can approve, and every role and team made earlier keeps
working unchanged.

## Decisions

1. The security analyst does not run scans by default. One tick adds it.
2. Nine templates are no longer offered on their own. Roles and teams made from
   them are untouched.
3. The built-in Remediator keeps its nine permissions.
4. Security and approval teams follow the assets they see. They are not
   responsible for them.
5. The Executive template reads the organization's dashboards. An owner or an
   administrator gives a person a role that sees everything; only an owner gives
   one to a team.

## Requirements

The work ships in three parts. A pull request says which part it delivers.

**Part 1: the catalog**

- **R1.** A template has a stable `id`, a `version`, and three more fields:
  `offered` (it may be chosen for something new), `group` (`first`, `more`,
  `addon`, or `retired` for one that is not offered) and `replaced_by` (what to use
  instead: a template id or the slug of a built-in role; empty when offered).
- **R2.** First: `security-analyst`, `vulnerability-manager`, `risk-approver`,
  `external-tester`. More: `appsec-engineer`, `validation-engineer`, `researcher`,
  `executive`, `program-lead`, `auditor`. Add-on: `scan-operator`. The list is
  returned in this order.
- **R3.** Not offered, and kept in the catalog under their ids:

  | Template | Replaced by |
  |---|---|
  | `bounty-triager`, `threat-intel-analyst`, `detection-engineer` | `security-analyst` |
  | `validation-lead` | `validation-engineer` |
  | `ci-integrator`, `sensor-operator` | built-in `viewer` |
  | `remediation-owner` | built-in `remediator` |
  | `remediation-lead` | built-in `remediation_lead` |

  An id is never removed and never given another meaning. The replacement holds
  everything the old template held, with these exceptions: `security-analyst` does not
  record compensating controls or read simulations and pentest campaigns, which
  `detection-engineer` did; the built-in roles hold less than the templates they
  replace. Nobody is moved, so nobody loses a permission.
- **R4.** These templates gain permissions, lose none, and get a new version:

  | Template | Gains |
  |---|---|
  | `security-analyst` | `attack_surface:programs:read`, `ctem:attacker_profiles:read`, `ctem:attacker_profiles:write`, `findings:credentials:write`, `findings:remediation:write`, `threat_intel:write` |
  | `vulnerability-manager` | everything `security-analyst` holds, and `assets:write`, `ctem:cycles:write`, `team:groups:read` |
  | `appsec-engineer` | `findings:bulk_update`, `findings:exposures:triage`, `findings:remediation:write` |
  | `validation-engineer` | everything `validation-lead` holds |

  `vulnerability-manager` held `scans:write` and `scans:execute` before this change and
  keeps them. They do not come from `security-analyst`, which has neither.

- **R5.** `security-analyst` holds neither `scans:write` nor `scans:execute`.
  Together with `scan-operator` it can create and run a scan.
- **R6.** Every template passes the separation-of-duties rules, offered or not, and
  so does `security-analyst` together with `scan-operator`.
- **R7.** The built-in Remediator holds the same nine permissions as before.
- **R8.** A template's description promises nothing its permissions do not allow.
  `sensor-operator` says that restarts and updates stay with administrators.
- **R9.** An upgrade changes no permission of any role or team. Those made from a
  template of R4 show that an update is available, and an editor decides.
- **R10.** Setting a team's access accepts a template that is not offered when the
  team already carries it, and leaves that role as it is. When the template would be
  new to the team the answer is 400 and names what to use instead; nothing is stored.
  "Already carries" means what is stored when the request arrives: removing such a
  template in the form and adding it back before saving changes nothing and is
  accepted. Once a save without it is stored, it is new to the team again.
  Creating a team with its access in one request is refused in the same way: no
  template is carried yet, so every one is new.
- **R11.** Creating a role with the `template_id` of a template that is not offered is
  refused in the same way.
- **R12.** A role or team made from a template that is not offered reports
  `offered: false` and `replaced_by`. This is information: no action moves it.
- **R13.** The web lists offered templates only, for a role and for a team. A team
  that carries another one still shows it, ticked, with "No longer offered. If you
  remove it, you cannot add it again."
- **R14.** The web takes names and descriptions from its dictionaries by id, in
  English and Vietnamese. An id without an entry shows the text of the API.

**Part 2: teams that follow assets**

- **R15.** A team is linked to an asset as responsible or as following. Members see
  the asset either way.
- **R16.** People in a team that follows an asset may approve on it when they hold the
  permission and did not ask for it themselves. People in a team that is responsible
  for it may not: the page does not offer them the button and says why, instead of
  refusing after they confirm.
- **R17.** Changing the link in an assignment rule also changes the assets that rule
  has already linked, after showing how many. A link made by hand is not changed.
  "Updated" is shown only when the assets have the new link, and a sync gives the same
  result.
- **R18.** Before a change leaves an asset with no responsible team or person, the form
  says how many assets that concerns.
- **R19.** Changing how a team is linked to assets follows the same rules as changing
  what the team may do, and the audit entry holds the earlier and the new link.
- **R20.** Existing links are not changed by an upgrade.
- **R24.** Changing the type of a team changes it, or is refused with the reason. It is
  never answered as done when nothing changed.

**Part 3: the Executive template**

- **R21.** `executive` gains `dashboards:org:view`, with a new version. It changes
  nothing.
- **R22.** A role that reads the organization's dashboards counts as one that sees
  everything wherever a team is concerned: only an owner gives it to a team, and a
  team with people from outside the organization cannot carry it.
- **R23.** An administrator gives such a role to a person after a recent sign-in.

## Acceptance scenarios

1. **Choosing a template** (R1, R2, R3)
   - Given an administrator
   - When they list the templates
   - Then every one of the 19 ids is there, the four of `first` come first, and each
     one that is not offered names a replacement that exists
2. **Assignment rules open** (R4)
   - Given a person whose only role was made from `vulnerability-manager`
   - When they open the assignment rules page
   - Then every route it needs accepts them, and they can save a rule
3. **The analyst does not scan** (R5)
   - Given a team that carries `security-analyst`
   - When a member with no other right creates a scan
   - Then it is refused, and once the team also carries `scan-operator` it is accepted
4. **Nothing changes on upgrade** (R9)
   - Given roles made from the earlier version of each template of R4
   - When the catalog is read again
   - Then their permissions are the same and the offer names only what was added
5. **A team with an old template saves** (R10, R12)
   - Given a team that carries `bounty-triager`
   - When an owner saves its access with `bounty-triager` and `risk-approver`
   - Then the team carries both, the first role has the same id and the same
     permissions as before, and the answer says it is no longer offered
6. **An old template is not new again** (R10)
   - Given a team that does not carry `bounty-triager`
   - When an owner saves its access with it
   - Then the answer is 400, names Security analyst, and the team's access is unchanged;
     a team that carried it and was saved without it gets the same answer
7. **A role from an old template** (R11, R12)
   - Given a role made from `bounty-triager` before the upgrade
   - When its page is read, and another role is created with that template id
   - Then the first reports `offered: false`, and the second is refused with 400
8. **An unknown template** (R10, R11)
   - Given an id that was never in the catalog
   - When it is used for a team or a role
   - Then the answer is 400, as before
9. **An update keeps hand edits** (R4, R9)
   - Given a role made from the earlier `security-analyst`, with one permission
     removed by hand
   - When an editor applies the update
   - Then the six permissions are added and the removed one stays removed
10. **More than the editor holds** (R9)
    - Given a role manager who does not hold `threat_intel:write`
    - When they apply that update
    - Then the answer is 403 and the role is unchanged
11. **The team form** (R13)
    - Given a team that carries `bounty-triager`
    - When its access is opened
    - Then it lists the offered templates and `bounty-triager`, marked no longer
      offered, and no other retired one
12. **Two languages** (R14)
    - Given the console in Vietnamese
    - When the templates are listed
    - Then names and descriptions are Vietnamese, and an id the dictionary does not
      know shows the name from the API
13. **A following team approves** (R15, R16)
    - Given a team that follows an asset and carries `risk-approver`
    - When somebody outside the team asks to accept a risk on that asset
    - Then a member of the team can decide, and once the team is responsible for the
      asset they cannot
14. **A rule is edited** (R17, R18)
    - Given a rule that linked three assets, one of which was also linked by hand
    - When the rule's link changes to following
    - Then two assets change, the third does not, and the form said so before saving
15. **The link is audited** (R19)
    - Given a person who may not change what a team may do
    - When they change how it is linked to an asset
    - Then it is refused; and an allowed change records both links
16. **Executive on a team** (R21, R22)
    - Given a team with a person from outside the organization
    - When an owner gives it `executive`
    - Then it is refused and names that person; without outsiders an owner may, and an
      administrator may not
17. **Auditor for a person** (R23)
    - Given an administrator
    - When they give a person a role made from `auditor`
    - Then it needs a recent sign-in and is then accepted

## Permissions and isolation

- Who may do it: unchanged. `team:roles:read` lists the catalog, `team:roles:write`
  creates and updates a role, `team:roles:assign` with `team:groups:write` sets a team's
  access. The writes need a recent sign-in.
- Data scope: the catalog is the same for every organization and holds no data.
- Another organization: its roles and teams answer 404.
- What could be abused, and what stops it: a wider template version is never applied by
  itself, and an editor cannot give a permission they do not hold. A template that is
  not offered cannot be used to start something new, whatever the client sends: the
  server decides, the web only hides it.
- Audit: role created, role updated, team access set, as before. Part 2 adds the earlier
  link to the event that records a changed link.

## Data

- Migration: none for parts 1 and 3. Part 2 says so in its own pull request.
- Existing data: unchanged. Going back to the earlier release is safe: every id exists
  there, and a role that took a newer version simply shows no update. The earlier release
  shows a team that carries `scan-operator` as an add-on with an ordinary preset of
  that name, with the same permissions.
- Size: 19 templates in one answer.

## Interface

- `GET /api/v1/roles/templates` returns every template with `offered`, `group` and
  `replaced_by`. A client that does not know them keeps working.
- Using a template that is not offered for something new answers 400
  `ROLE_TEMPLATE_NOT_OFFERED` with the names of the template and of its replacement.
- `GET /api/v1/groups/{groupId}/access` and the `template` part of a role carry `offered`
  and `replaced_by`.
- Names: Security analyst, Security lead, Risk approver, External tester, Application
  security engineer, Tester, Bug hunter, Executive, Program owner, Auditor, Scan operator.
- Nothing is chosen in advance, neither a template nor what a team sees.

## Out of scope

- Kinds of team, and creating a team in one request.
- The layout of the forms that create a role or a team: which templates come first, the
  link to the others, the tick for scans, comparing two templates.
- Taking only part of a template update.

## Open questions

None.

## Tests

Each test is written first and fails without the change, for the reason given.

| Requirement | Test | Fails today because |
|---|---|---|
| R1, R2, R3 | `pkg/domain/permission` `TestRoleTemplates_Catalog`, `TestRoleTemplates_ReplacementsCanBeUsed`; `internal/infra/http/handler` `TestListRoleTemplates_SaysWhatIsOffered` | the fields do not exist |
| R3 | `pkg/domain/permission` `TestRoleTemplates_NoIDIsEverRemoved` | passes today; it guards the ids |
| R4 | `pkg/domain/permission` `TestRoleTemplates_SupersetsOfWhatTheyReplace`, `TestRoleTemplates_VersionPinned` | the replacements lack permissions |
| R4 | `internal/authzdoc` `TestRoleTemplates_PersonaFlows` | `GET /api/v1/groups` refuses `vulnerability-manager` |
| R5, R6 | `pkg/domain/permission` `TestRoleTemplates_AnalystScansOnlyWithTheAddon`, `TestRoleTemplates_SeparationOfDuties` | the add-on is not known |
| R7 | `pkg/domain/permission` `TestFixerRoles_AreBounded` | passes today; it guards the role |
| R8 | `pkg/domain/permission` `TestRoleTemplates_SensorOperatorPromisesNoRestart` | the description promises a restart |
| R9 | `tests/unit` `TestRoleTemplate_NewVersionIsOfferedNotGiven` | there is no new version |
| R10, R12 | `internal/infra/http/routes` `TestTeamAccess_RetiredPresetStaysAndIsNotNew` | the preset is accepted as new |
| R10 | `internal/infra/http/routes` `TestCreateTeamWithAccess_RetiredTemplateIsRefused` | the team is created with it |
| R11, R12 | `tests/unit` `TestRoleTemplate_RetiredTemplateStartsNoRole` | the role is created |
| R10, R11 | `internal/infra/http/handler` `TestTemplateNotOffered_NamesTheReplacement` | there is no such answer |
| R13, R14 | web `role-templates.test.tsx`, `team-access-panel.test.tsx`, `authz-reference.test.ts` | all 19 are listed, in English |
| R15, R16, R20 | part 2, `internal/infra/postgres`: approver pool by link | |
| R17, R18, R19 | part 2, `internal/app/scope` and `internal/infra/http/routes` | |
| R24 | part 2, `internal/infra/http/routes`: changing a team's type | the answer is 200 and the type stays |
| R21, R22, R23 | part 3, `pkg/domain/permission` and `internal/infra/http/routes` | |
