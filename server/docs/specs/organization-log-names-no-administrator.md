# The organization's log names no administrator

- Status: Building
- Design: [platform-changes-in-organization-log.md](platform-changes-in-organization-log.md)

## Problem

Entries about sign-in, the first owner, the audit chain, console pages and support
sessions show an organization the e-mail address and the network address of the
platform administrator. The organization needs to know that the platform acted,
what it did and when. Who it was belongs in the platform's own log.
Support access is the exception: an owner gives it to a named person.

## Requirements

- **R1.** Whatever way an organization reads its log, an entry of a platform
  administrator says "platform administrator" and holds no name, e-mail address,
  id, network address, browser, session or second-step detail of the person. This
  covers list, detail, history of a resource, activity of a person, export (CSV
  and JSON lines), API keys, the timeline of a sensor and the security overview.
- **R2.** An entry of a member that names the administrator of an SSO change they
  decided keeps the member and leaves out the administrator.
- **R3.** Search and filters do not confirm a guess: the address, a part of it or
  the id of an administrator finds none of these entries, and the total is 0. The
  time does not tell either: every term is the same query, and the index holds no
  address that is left out of the page. What the page shows can be searched.
- **R4.** Entries stored by earlier versions read the same way.
- **R5.** Stored rows and the hash chain do not change. The administrators' log
  still names the person.
- **R6.** E-mails and notifications to the organization about these events do not
  name the person.
- **R7.** A changed idle policy was stored with the plain address of the
  administrator and a reason written for administrators. It reads as in R1,
  without that reason. The control plane, a program, is still named.
- **R8.** Entries of support access (given, taken back, session started and ended,
  each read) keep the administrator's name, because an owner chose that person.
  Everything else in R1 is left out of them too. Without a name, or when the name
  holds an e-mail address, they read as in R1.
- **R9.** Entries of members are the same as before.

## Acceptance scenarios

1. **An old sign-in change** (R1, R4, R5)
   - Given an entry stored as `platform-admin:ann@example.com` from 198.51.100.7
   - When an owner opens, lists or exports it
   - Then the actor is "Platform administrator", without address
   - And the stored row is the same and the chain is intact
2. **A guess** (R3)
   - When an owner searches for `ann@example.com`, or filters by her id
   - Then there are no entries, in the list and in the export
3. **Support access** (R8)
   - Given an owner gave support access to Ann Lee
   - When the owner reads the entries of that access and its sessions
   - Then they say "Ann Lee", without e-mail address, id or network address
   - And an entry of a sign-in change by Ann Lee says "Platform administrator"

## Permissions and isolation

- Who may do it: reading needs `audit:read`, as before.
- Another organization: unchanged, it reads nothing of it.
- What could be abused, and what stops it: guessing through search or a filter
  (R3); a new way to read the log that forgets this. The service that reads the log
  does it for every caller, so a new page or tool gets it too.
- Audit: none, reading is not an entry.

## Data

- Migration: a function gives the words of an entry as the organization reads it,
  a new index holds them, and the older index, which held the addresses, is
  dropped. The function uses only the columns of the entry.
- Existing data: unchanged. New support entries also store the name
  (`support_admin_name`), so it stays when the account is deleted. For older ones
  it is read from the support access.
- Size: a million entries take about 25 seconds and 11 MB, beside the older index
  until that is dropped. Entries are written and read meanwhile.

## Interface

- API: `actor_name` is new and holds the name in support entries; in the CSV it is
  the last column. `actor_email` is `platform-admin`; `actor_id` and `actor_ip` are absent
  (empty in the CSV). `requested_by` of an SSO change is empty.
- A program that collects the log through the API or the export no longer
  receives, for entries of platform administrators: their e-mail address, id and
  network address, the `platform_admin`, `support_admin` and `requested_by` values
  (now `platform-admin`, or the name in support entries), and the `step_up` and `actor_id` metadata. Rules in such
  a program that match `platform-admin:`, `console:` or `support:` have to match
  `platform-admin` and the action.

## Out of scope

- Finding support entries of earlier versions by the name: the entry does not hold
  it. The filter by action finds them, and newer entries are found by the name.
- An address in a text that the entry does not say is an administrator's. No version
  writes one. The page would show it, and the search would find it.
- The support access page: an owner gives access to a person by e-mail address and
  has to see to whom.
- An entry with the id of an administrator and no other sign of them: no version
  writes one. The page hides the person, and the search leaves the entry out.
- Notifications and e-mails sent before the upgrade.
- The log files of the server, which belong to the platform.

## Open questions

| Question | Answer |
|---|---|
| Can the owner still tie an entry to a support access? | Yes, by the id of the access in the entry. |

## Tests

| Requirement | Test |
|---|---|
| R1 to R5, R8, R9 | `internal/infra/http/routes` `TestOrganizationLog_NamesNoAdministrator_DB`; `pkg/domain/audit` `TestForOrganization_*` |
| R7 | `pkg/domain/audit` `TestForOrganization_IdlePolicy`, `TestOrganizationLog_NamesNoAdministrator_DB` |
| R8 | `TestForOrganization_SupportSessionKeepsTheName`; `internal/app/supportaccess` `TestSupportAccessSessions_DB` |
| R3, the same work for every term | `internal/infra/postgres` `TestAuditSearch_SameWorkForAnAdministratorAndNobody_DB` |
| R3, search and page have the same words | `internal/infra/postgres` `TestAuditLogWords_AreWhatTheOrganizationReads_DB` |
| The export: order of the columns, same as the list | `internal/infra/http/handler` `TestAuditExport_ColumnOrderAndTheSameMaskAsTheList` |
| A new reader of the log | `internal/infra/postgres` `TestOrganizationLog_EveryReaderIsKnown` |
| R1, sensor timeline | `internal/infra/postgres` `TestSensorActivity_NamesNoAdministrator_DB` |
| R1, security overview | `TestSecurityOverviewLastChanges_LatestAndTenantScoped` |
| R6 | `internal/app/supportaccess` `TestConsoleTenantAccessNotice_DB`, the grant and session test; `internal/app/auth` the SSO change message test |
