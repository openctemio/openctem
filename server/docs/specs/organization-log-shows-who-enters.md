# The organization's audit log shows who entered

- Status: Building
- Design: [entry requirements](../architecture/organization-settings.md#entry-requirements-on-every-organization-route)

## Problem

A sign-in belongs to a person and to no organization, so an organization's audit log does not say who came in, when and
from where, or whom its own sign-in rules kept out. An administrator who reviews an incident cannot answer that. Solved
when the log answers both questions without an entry for every token refresh.

## Requirements

- **R1.** The first time a session enters an organization, the organization's audit log gets `organization.entered`.
  Entering is a token for the organization (exchange, refresh, first organization, accepted invitation) or a request
  with the organization in its address.
- **R2.** The same session and organization never get a second one, also when requests arrive together.
- **R3.** When a sign-in rule of the organization refuses a member, the log gets `organization.entry_refused`, once for
  each session and reason.
- **R4.** A person who is not a member leaves no entry in the organization's log.
- **R5.** A refusal that is not the organization's own rule (the platform suspended it, a failure to decide) is not
  written as one.
- **R6.** An entry has the person, the session, the client address by the existing rule, the browser and how the person
  signed in. A sign-in through a provider that is not the organization's own is `other`: the log does not claim a
  password, and does not say whose provider it was.
- **R7.** Writing an entry never changes the answer of the sign-in. A failed write is tried again at the next request.
- **R8.** The two event names have labels in English and Vietnamese.

## Acceptance scenarios

1. **One session, two organizations** (R1, R2): given a member of A and B, when the session exchanges for A, refreshes
   three times and then sends requests to B, then A and B have one entry each.
2. **Two sessions** (R2): given a second sign-in whose first eight requests arrive together, then A has one more entry.
3. **A rule refuses** (R3): given A requires single sign-on, when a member with a password session tries twice by each
   way in, then A has one refusal with `SSO_REQUIRED`; when A lifts the rule, then the same session enters.
4. **A stranger** (R4): given the same rule, when a person outside A tries, then A's log has nothing about them.
5. **A suspended organization** (R5): then neither event is written.
6. **The log is down** (R7): given the audit write fails, then the person enters, and the next request writes the entry.

## Permissions and isolation

- Who may do it: nobody calls it; the server writes. Reading is the audit log as before (`audit:read`).
- Data scope: unchanged; the audit log needs full data access.
- Another organization: each entry has the tenant of the organization that was entered, checked against the person's
  membership first. A list of a person's memberships writes nothing.
- What could be abused, and what stops it: filling the log (one entry for each session, organization and reason);
  learning from the log about a person's other organizations (R4, R6); keeping a person out by breaking the log (R7).
- Audit: the two events. A refusal has severity medium.

## Data

- Migration: a new table `session_organization_marks` (session, organization, outcome), empty.
- Existing data: unchanged. Sessions that are open during the upgrade get their entry at their next refresh.
- Size: a few rows for each open session; they go with the session. The cost is one insert by primary key for each
  token refresh, and one for each session and organization every 15 seconds of requests (the time a pass is cached).

## Interface

No new endpoint, page or setting. The audit log page shows the events as "Organization entered" and "Organization entry
refused".

## Out of scope

- API keys and connected applications: they are no sessions and have their own events.
- An entry when a session leaves. A person who leaves the organization and joins again in the same session has no second
  entry.
- Sending the audit log to another system.

## Open questions

| Question | Answer |
|---|---|
| Is a member who still has to set up two-factor a refusal? | Yes: the organization's rule kept them out until then. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `internal/app/auth` `TestOrganizationEntered_OncePerSession` |
| R3, R4, R5 | `internal/app/auth` `TestEntryRefused_OnlyForMembers` |
| R6 | `internal/app/auth` `TestOrganizationEntered_OncePerSession`, `TestOrganizationEntered_SaysHowThePersonSignedIn` |
| R7 | `internal/app/auth` `TestOrganizationEntered_TriesAgainWhenTheLogFails` |
| R8 | `web/src/lib/api/__tests__/audit-action-labels.test.ts` |
