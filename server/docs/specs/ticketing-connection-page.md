# One page per ticketing connection says whether it works

- Status: Draft
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

An administrator who hears "no tickets arrive" has to open five dialogs and guess.
Nothing says which part fails or what to do. Solved when one page answers "does it
work?" line by line, each line with one fix, and never shows a good sign for
something that was not checked.

## Requirements

- **R1.** `/settings/integrations/ticketing/{id}` shows these lines, in this order: Login;
  Rights in the default project; Finding moves, ticket follows; Ticket moves, finding
  follows; Last ticket; Last problem. Each has a sentence and at most one button, its fix.
- **R2.** The page has one state: Working, Needs attention, Not working, Disconnected.
  Working needs a good login, no line with a problem and no refused ticket since the last
  one that was created.
- **R3.** What was not checked says so. When the login fails, the lines that need it say
  "Not checked, the login comes first".
- **R4.** Last ticket names the ticket and the time. Last problem names the time, the
  project and the field as Jira calls it, never Jira's own text or an id.
- **R5.** Check now runs the connection's own test and updates the lines in place.
- **R6.** The list shows the same state, and the cause under a connection that does not
  work or needs attention, with the fix as the row's button.
- **R7.** A person who may only read sees every line, no button that changes something, and
  one sentence saying who can.
- **R8.** Below the lines: one row per project tickets go to, with what Jira receives
  (Title only, Key facts, Full text) and whether it has a field mapping.

## Acceptance scenarios

1. **All good** (R1, R2): given a good login, all rights and a ticket created an hour ago, then Working.
2. **Login refused** (R2, R3): then Not working, Login offers Update token, and rights and both
   directions say that the login comes first; none has a good sign.
3. **A right is missing** (R2): then Needs attention, and the line names the right.
4. **Refused ticket** (R2, R4): given a refusal after the last ticket, then Needs attention and the
   field is named; given a ticket created after it, then the problem is no longer counted.
5. **Changes from Jira off but messages arrive** (R1): then the line says so and offers Turn on.
   - Given no default project, then the rights line says that a project must be chosen first, with a neutral
     sign: the connection test proves the login only.
   - Given a right name the console does not know, then it is left out, and the line still says that a right
     is missing.
6. **Nothing yet** (R1): given no ticket so far, then Last ticket says "None yet" with a neutral sign.
7. **Check now** (R5): then the button is busy, lines keep their place, the time changes, and a second
   press does nothing.
8. **Reader** (R7): then the page opens without buttons that change something, and the API refuses the change.
9. **Findings out of scope** (R4): given the last ticket belongs to a finding the person may not see,
   then the ticket is named without a link to the finding or its title.
10. **How many wait** (R4): given a person who may only read, then the number of waiting findings is not
    shown: it counts the whole organization.
11. **Another organization or an unknown id**: 404. **Not a ticketing connection**: 404.
12. **Phone**: at 390 px nothing is cut and the lines come first.

## Permissions and isolation

- Who may do it: `integrations:read` to see it; Check now and every fix keep the gate they have today.
- Data scope: finding facts follow the person's scope (9). Organization-wide counts need `integrations:manage` (10).
- Another organization: 404; every read is by organization and connection.
- What could be abused, and what stops it: text that Jira sent (project, field and right names) is shown as
  text, cleaned and cut to a length; the answer holds no address beyond the site, no account and no credential.
- Audit: none for reading.

## Data

- Migration: one index on `ticket_links (tenant_id, integration_id, created_at DESC)`, built concurrently.
- Existing data: unchanged.
- Size: the page reads one connection; the newest link comes from the index.

## Interface

`GET /api/v1/integrations/{id}/ticketing-status`: `state`, `checked_at`, `lines[]` (`id`, `result` of good,
problem, not_checked, none or off, `code`, `params`), `last_ticket`, `last_problem`, `projects[]`. The words are the
console's, from the codes.

Where each line comes from:

| Line | Source |
|---|---|
| Login | the stored result of the connection test: connected, or its failure code (login refused, not reached, and the others) |
| Rights | the same result: connected with `INTEGRATION_MISSING_RIGHTS` and the names of the rights |
| Finding moves, ticket follows | the connection's stored switches |
| Ticket moves, finding follows | the stored switch and the reading state |
| Last ticket | the newest link the platform created on the connection |
| Last problem | the stored create refusal of each kind, and the creates held after a failure |

## Out of scope

- The end date of the token, and a mapping draft made from a connection's earlier settings: two following
  pull requests.
- Checks nobody makes today (options that are gone, a path through the workflow). They are not hinted at.
- A test ticket.

## Tests

Filled in with the code.
