# Create a ticket from a finding: see where it goes and what is sent

- Status: Building
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

The Create ticket dialog asks for a project and an issue type without saying what
the tracker will receive, offers every project of the default site, and answers a
refusal only after Create. A person who may create tickets but not read
integrations gets no list at all. Solved when the dialog opens filled in, shows
what is sent, and creates in one press.

## Requirements

- **R1.** One read answers, for one finding: the destination the rules choose, the other
  projects the organization uses for tickets, their issue types, and what a chosen
  destination would receive.
- **R2.** Only projects already used for tickets are named (default project, routing,
  route table, field mappings), never the site's full list.
- **R3.** A project with a published field mapping offers only the types that have one.
  A project without any offers the connection's finding type, and says that the full
  text goes there. A mapping that only logs counts as none: the create sends the
  built-in ticket with the full text, so the dialog says Full text as well.
- **R4.** A finding that may not leave gets the reason at once and no Create button. The
  create request still refuses by itself.
- **R5.** A finding below the create policy is created in one press; the dialog says so in
  one line, and the audit entry stays.
- **R6.** A ticket that exists already is shown first, with Create another.
- **R7.** After a refusal by Jira the dialog stays open with its values.
- **R8.** Nothing is created that was not shown. Create stays off until what is sent is
  shown for the chosen project and issue type. When it cannot be read, the dialog says so
  and offers to try again.

## Acceptance scenarios

1. **Opens filled in** (R1): given a rule that sends the finding to PAY, then PAY and its type are chosen and what is sent is shown.
2. **Another project** (R1): given another project is chosen, then the types and what is sent follow it.
3. **Two sites** (R1): then each project shows its site, and Create goes to the chosen site.
4. **Not a ticket project** (R2): given the account sees a project no ticket goes to, then it is not in the answer.
5. **Only mapped types** (R3): given a mapping for one of three types, then one type is offered.
6. **No mapping** (R3): then the dialog says full text before Create.
7. **Pentest finding** (R4): then the reason is shown, and the campaign only to a person who may see it.
8. **Below the policy** (R5): then one press creates it and `ticket.created_below_threshold` is written.
9. **Ticket exists** (R6): then its key is a link and Create another is beside Close.
10. **No permission to read integrations** (R1): given `findings:write` only, then the dialog works.
11. **Out of scope or another organization**: 404, without a hint that the finding exists.
   - Given a published mapping that only logs, then its type is not offered as mapped and the dialog says Full text.
12. **Another choice is still loading** (R8): given another project or issue type was just chosen, then Create is off
    and the earlier preview is gone.
13. **Preview cannot be read** (R8): then the dialog says so, Create is off, and Try again reads it once more.
14. **Tracker down** (R7): the read asks no tracker, so the dialog still opens.
15. **Type by id alone** (R8): given a create that names only `issue_type_id`, then the ticket has that type; no route,
    rule or default type replaces it.

## Permissions and isolation

- Who may do it: `findings:write`, the permission of Create ticket.
- Data scope: the finding must be in the person's scope, else 404. The values shown come from that finding only.
- Another organization: 404; connections, routes and mappings are read by organization.
- What could be abused, and what stops it: learning the organization's Jira projects: only
  those a ticket of this person could go to are named, and no account, address or credential.
  The preview runs the same content rules as the create, so it never shows more than Jira gets.
- Audit: none for the read; the create keeps its entries.

## Data

- Migration: none.
- Size: a few rows per connection; the preview is made for one destination per request.

## Interface

`GET /api/v1/findings/{id}/ticket-options?integration_id=&project_key=&issue_type_id=`. Without a
destination the rules choose it. `POST /api/v1/findings/{id}/create-ticket` also accepts
`issue_type_id`, so the type shown is the type created on a site in another language.

## Out of scope

- Sending to a project that is not set up. Setting one up is in the settings.

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/app/jira` `TestTicketOptions_ChosenIsWhereTheCreateGoes`, `TestTicketOptions_Pick`, `TestTicketOptions_WhatIsSent` |
| R1 | `tests/integration` `TestTicketOptions_PreviewIsWhatTheMappingSends` |
| R1, access | `internal/infra/http/routes` `TestTicketOptions_ScopeAndPermission_DB` |
| R2, R3 | `internal/app/jira` `TestTicketOptions_OnlyTicketProjects`, `TestTicketOptions_RouteRules` |
| R4 | `internal/app/jira` `TestTicketOptions_OutboundRefusal` |
| R5, R6 | `internal/app/jira` `TestTicketOptions_BelowPolicyAndExistingTickets` |
| R8 | `internal/app/jira` `TestCreateTicket_IssueTypeIDAloneIsKept` |
| R3 to R8 | `web/src/features/findings/components/__tests__/create-ticket-dialog.test.tsx` |
