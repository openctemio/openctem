# The organization's log names no administrator

- Status: Building
- Design: [platform-changes-in-organization-log.md](platform-changes-in-organization-log.md)

## Problem

Entries about sign-in, the first owner, the audit chain, console pages and support
sessions show an organization the e-mail address and the network address of the
platform administrator. The organization needs to know that the platform acted,
what it did and when. Who it was belongs in the platform's own log.

## Requirements

- **R1.** Whatever way an organization reads its log, an entry of a platform
  administrator says "platform administrator" and holds no name, e-mail address,
  id, network address, browser, session or second-step detail of the person. This
  covers list, detail, history of a resource, activity of a person, export (CSV
  and JSON lines), API keys, the timeline of a sensor and the security overview.
- **R2.** An entry of a member that names the administrator (support access given
  or taken back, an SSO change decided) keeps the member and leaves out the
  administrator.
- **R3.** Search and filters do not confirm a guess: the address, a part of it or
  the id of an administrator finds none of these entries, and the total is 0.
- **R4.** Entries stored by earlier versions read the same way.
- **R5.** Stored rows and the hash chain do not change. The administrators' log
  still names the person.
- **R6.** E-mails and notifications to the organization about these events do not
  name the person.
- **R7.** Entries of members are the same as before.

## Acceptance scenarios

1. **An old sign-in change** (R1, R4, R5)
   - Given an entry stored as `platform-admin:ann@example.com` from 198.51.100.7
   - When an owner opens, lists or exports it
   - Then the actor is "Platform administrator", without address
   - And the stored row is the same and the chain is intact
2. **A guess** (R3)
   - When an owner searches for `ann@example.com`, or filters by her id
   - Then there are no entries, in the list and in the export
3. **Support access** (R2)
   - When an owner reads the entry of the access they gave
   - Then it shows the owner, and "platform administrator" for whom it was given to

## Permissions and isolation

- Who may do it: reading needs `audit:read`, as before.
- Another organization: unchanged, it reads nothing of it.
- What could be abused, and what stops it: guessing through search or a filter
  (R3); a new way to read the log that forgets this. The service that reads the log
  does it for every caller, so a new page or tool gets it too.
- Audit: none, reading is not an entry.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: the search checks its matches once more, without the address, and only
  for entries that hold one.

## Interface

- API: `actor_email` is `platform-admin`; `actor_id` and `actor_ip` are absent
  (empty in the CSV). `requested_by` of an SSO change is empty.
- A program that collects the log through the API or the export no longer
  receives, for entries of platform administrators: their e-mail address, id and
  network address, the `platform_admin`, `support_admin` and `requested_by` values
  (now `platform-admin`), and the `step_up` and `actor_id` metadata. Rules in such
  a program that match `platform-admin:`, `console:` or `support:` have to match
  `platform-admin` and the action.

## Out of scope

- The support access page: an owner gives access to a person by e-mail address and
  has to see to whom.
- Notifications and e-mails sent before the upgrade.
- The log files of the server, which belong to the platform.

## Open questions

| Question | Answer |
|---|---|
| Can the owner still tie an entry to a support access? | Yes, by the id of the access in the entry. |

## Tests

| Requirement | Test |
|---|---|
| R1 to R5, R7 | `internal/infra/http/routes` `TestOrganizationLog_NamesNoAdministrator_DB`; `pkg/domain/audit` `TestForOrganization_*` |
| R1, sensor timeline | `internal/infra/postgres` `TestSensorActivity_NamesNoAdministrator_DB` |
| R1, security overview | `TestSecurityOverviewLastChanges_LatestAndTenantScoped` |
| R6 | `internal/app/supportaccess` `TestConsoleTenantAccessNotice_DB`, the grant and session test; `internal/app/auth` the SSO change message test |
