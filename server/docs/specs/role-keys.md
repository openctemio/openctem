# Built-in role keys: remediator and remediation_lead

- Status: Agreed
- Design: none

## Problem

The built-in roles are shown as Remediator and Remediation lead, but the API,
SCIM and the single sign-on settings still call them `fixer` and `fix_lead`.
Administrators and integrations have to know two names for one role. It is
solved when every answer uses the new keys and nobody's access has changed.

## Options

| | A. One release | B. Two releases |
|---|---|---|
| What ships | Code and stored keys change together | First release reads both keys and answers with the new ones; the next one changes the stored keys |
| Going back one version | The previous server refuses the new keys: people with these roles are locked out until the keys are changed back by hand | Safe after either release |
| During a rolling upgrade | Old servers still running refuse new tokens and cached memberships | Old and new servers read each other's data |
| Cost | One migration | The same migration, one release later |

**Choice: B.** Every documented rollback puts the previous server on the newer
database and none runs a down migration, so A has no safe way back.

## Requirements

The two steps never share a release: servers of the release before the first step
know only the old keys, so the stored ones may change only when every server that
can still run reads both.

First release:

- **R1.** API, SCIM and settings accept both the old and the new key.
- **R2.** API answers and exports give only the new key.
- **R3.** Everything another server version can read (database, access tokens,
  shared cache) keeps the old key. No migration changes it.
- **R4.** The release works in full on a database whose stored keys have already
  changed, including adding members and changing roles. The next release's
  migration is written first, so this is tested on a converted database.
- **R5.** One package holds the two pairs and translates in both directions. A
  test fails when other code names one of these keys or turns text into a role
  without it.
- **R6.** Both the old and the new keys are reserved for custom roles.
- **R7.** Audit entries keep the recorded key, and pages show the role's name
  for either key.
- **R11.** A page that meets a key it does not know shows the name the server
  gave, or the key. It loses no page or button and does not fail.

Next release:

- **R8.** The migration changes the stored keys. Role ids, permissions, holders
  and the dates of their grants stay the same.
- **R9.** The database keeps accepting both keys, so the first release can still
  write after a rollback.

Both:

- **R10.** An organization's own role that already has the key `remediator` or
  `remediation_lead` stays as it is: same key, name, permissions and holders. It
  does not collide, because keys are unique within one organization and built-in
  roles belong to none.

## Acceptance scenarios

1. **Old key in** (R1, R2, R3)
   - Given an administrator
   - When they invite someone with `role: fixer` or `role: remediator`
   - Then both answers say `remediator`, and the stored row is the same
2. **Open session** (R3)
   - Given a token and a cached membership written by the previous release
   - When their holder calls the API during the upgrade, or after a rollback
   - Then each call gets the same answer as before
3. **Rollback from the next release** (R4, R9)
   - Given a database with the new keys
   - When the first release adds a member, changes a role and lists members
   - Then the role and its grant are right, and the counts are right
4. **Scan approval rule** (R1, R3, R8)
   - Given a rule that asks for approval when a Remediator starts a scan
   - When the stored key, the rule or the token uses either key
   - Then the scan still waits for approval
5. **Own role with the same key** (R10)
   - Given an organization role with the key `remediator`
   - When the migration runs
   - Then it succeeds, and the holders' permissions are identical
6. **Tab left open** (R11)
   - Given a tab of the previous release
   - When its next request is answered with `remediator`
   - Then it works as before, and a role label may read `remediator`, "Remediator"
     in English or "Member" until the tab reloads
7. **Unknown key** (R1)
   - When a request, a token or a cached membership holds any other key
   - Then it is refused, as today

## Permissions and isolation

- Who may do it: unchanged. No permission, role level or endpoint changes.
- Another organization: unchanged. Built-in roles are found by id, never by a key
  an organization can choose.
- What could be abused, and what stops it: a custom role that takes a built-in
  key (reserved, and lookups go by id); a mapping that raises someone's level (a
  test pins the level and permissions of both keys); an approval rule that stops
  matching (scenario 4); an unknown key read as a valid role (scenario 7).
- Audit: no new event. Old entries are not rewritten.

## Data

- First release: no migration for the keys. The check of the join request table
  knows `fixer` since that table takes Remediator at all; one more migration lets
  it take `remediator` too, so it accepts both from this release on.
- Next release, in this order: the function that keeps grants in step with
  memberships finds roles by either key and does nothing when the role is the
  same; the checks on members, invitations, SAML providers, SCIM group mappings
  and verified domains (two) accept both keys, added `NOT VALID` and validated in
  a second migration; the two rows in `roles`; the rows of those tables and of
  identity providers; the view `v_user_effective_role`.
- Locks: a short exclusive lock per table for each check. Validation does not
  block writes. Updates touch only rows that hold one of the two keys.
- Not rewritten: scan rules (stored as JSON; compared through the package) and
  audit entries.
- Undo: the down migration restores the old keys. It is run twice in the tests,
  with row counts and grants compared before and after.
- An installation that skips the first release and then goes back: people with
  these two roles are refused until they upgrade again. Nobody gains access. The
  upgrade notes say so.

## Interface

What a tab of the previous release shows for the new keys. No page and no right
depends on them there: pages open and buttons show by permission.

| Where | Until the tab reloads |
|---|---|
| Account, organization switch, SCIM mappings, sign-in defaults | The key itself, `remediator` |
| Role list and role details | The server's English name |
| Member dialog | "Member" as the label and no choice selected; choosing a role again saves it |

The tab reloads by itself at its first refused action or missing file
(`old-tab-after-upgrade.md`), or when the person reloads it. What it sends uses
the old keys, which are accepted.

What leaves the server with a role in it:

| Where | Key |
|---|---|
| API answers, including pending sign-in changes and member counts | New |
| SCIM group mappings | New |
| Audit entries written from this release on: API, CSV and JSON Lines export | New, in the values and the message |
| Audit entries written before | Old, never rewritten |
| Notices and their e-mails, and the channels and webhooks they go to | The role's name; a notice about a sign-in change or a person joining says the new key |
| Findings and other CSV files | No role key |
| Database, access tokens, shared cache | Old, until the next release |

The changelog says that API answers change from `fixer` and `fix_lead` to
`remediator` and `remediation_lead`, and that the old keys are still accepted.

## Out of scope

- The finding closure value `closed_by_fixer`.
- Removing the old keys from input.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | Each role-bearing endpoint, both keys in, new key out |
| R3 | Token, cache and row bytes equal the previous release's |
| R4, R9 | The membership, SCIM, sign-in and join tests again on a database converted by the next release's migration |
| R1, R8 | Scan rule matching with all four combinations of keys |
| R5 | Source checks in `tools/lint/rolekeys` (server) and `role-key.test.ts` (web), each with a planted key; every request and answer field with a role is a `rolekey.Key`; schema check that lists every column and check naming a role key |
| R6 | Custom role creation with each of the four keys |
| R7, R11 | `role-key.test.ts`: names for the old, new and an unknown key |
| R8, R10 | Migration test: rights, grants and counts before and after |
