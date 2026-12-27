# One page per ticketing connection says whether it works

- Status: Agreed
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
  Working needs a login proven within the last 24 hours, no line with a problem and no
  refused ticket since the last one that was created.
- **R3.** What was not checked says so. When the login fails, the lines that need it say
  "Not checked, the login comes first".
- **R9.** A login is proven by the newest of: a good connection test, a ticket the platform
  created, an answer to reading changes. A refused login or an unusable token while
  reading counts against it, whatever the test said before. A test that failed or did
  not end is no proof, and a webhook message proves nothing about the login. A new
  address, account or token ends every earlier proof: the connection is not tested. When
  Jira does not answer the test, the Login line says so and that it is tried again.
- **R10.** An old proof is not a good sign. When the newest one is older than 24 hours, the
  Login line says when it was last proven, with a neutral sign, and the state is Needs
  attention with Check now. When a person who may manage opens the page then, it checks
  once by itself.
- **R11.** The list reads every connection's state in one request, with the same number of
  database queries for one connection as for twenty.
- **R4.** Last ticket names the time and, for a person who may manage, the ticket. Last
  problem names the time, the ticket type and the fields as Jira calls them, never Jira's
  own text or an id.
- **R5.** Check now runs the connection's own test and updates the lines in place.
- **R6.** The list shows the same state, and the cause under a connection that does not
  work or needs attention. An old proof alone is no alarm in the list: it shows "Not checked lately",
  neutral and not counted. A login never proven shows "Not checked yet" the same way.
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
   - Given rights the console knows and one it does not, then the line names the known ones and ends with
     "and one more right"; the unknown name is written to the server log. Given only an unknown one, then
     the line says that a right is missing, and never shows a good sign.
   - Given changes are on, then the line says which way they arrive (read every 2 minutes, or by webhook) and
     when Jira last answered.
   - Given reading stopped, or it never answered although it should have, then the line is a problem and the
     state is Needs attention. It is never neutral.
   - Given reading says that the login was refused, although the last test was good, then Login is the problem
     and the state is Not working.
   - Given reading says that the token is missing or unreadable, although the last test was good, then Login is
     the problem, asks for the token again, and the state is Not working.
6. **Nothing yet** (R1): given no ticket so far, then Last ticket says "None yet" with a neutral sign.
7. **Check now** (R5): then the button is busy, lines keep their place, the time changes, and a second
   press does nothing.
   - Given the newest proof is 25 hours old and a person who may manage opens the page, then one check runs by
     itself and the lines show its result; opening it again within 24 hours of a good result runs none.
   - Given the same and a reader, then no check runs, the Login line says when it was last proven, and the state
     is Needs attention.
   - Given the last test is a month old and a ticket was created an hour ago, then the login is good and no
     check runs. The same with reading that answered 2 minutes ago.
   - Given the automatic check fails, then the page shows the failure and does not try again by itself.
8. **Reader** (R7): then the page opens without buttons that change something, and the API refuses the change.
9. **Which ticket was the last** (R4): given a person who may only read, then Last ticket has the time and no key or
   link: it may belong to a finding they may not see. A person who may manage gets both.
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
- Size: one query for the state of all connections of an organization, plus one for the mappings and one for
  the route table on the page of one connection. The newest link comes from the index.
- Load on Jira: the automatic check is one test per connection and day at most, because a good result counts as
  a proof for 24 hours and a failed one is not old but a problem.

## Interface

`GET /api/v1/integrations/ticketing-status` for the list: `state`, `lines[]` and the times, per connection.
`GET /api/v1/integrations/{id}/ticketing-status`: the same for one, with `projects[]`. In both: `state`,
`login_proven_at`, `check_due` (the newest proof is too old), `lines[]` (`id`, `result` of good,
problem, neutral, waiting or off, `code`, `params`), `last_ticket`, `last_problem`. The words are the
console's, from the codes.

Where each line comes from:

| Line | Source |
|---|---|
| Login | the stored result of the connection test: connected, or its failure code (login refused, not reached, and the others) |
| Rights | the same result: connected with `INTEGRATION_MISSING_RIGHTS` and the names of the rights, or with `INTEGRATION_RIGHTS_NOT_CHECKED` when Jira did not answer about them (neutral) |
| Finding moves, ticket follows | the connection's stored switches |
| Ticket moves, finding follows | the stored switch and the reading state |
| Last ticket | the newest link the platform created on the connection |
| Last problem | the stored create refusal of each kind, and the creates held after a failure |

## The page

The header has the name, the site, the state, **Check now** and the same menu as the row in the list. The name in
the list opens the page. Below: the lines (R1), then the projects (R8). The buttons on the lines:

| Line | Button | When |
|---|---|---|
| Login | Update API token | the login was refused |
| | Add API token | there is no token |
| | Enter API token | the stored token cannot be read |
| Rights | Choose project | there is no default project |
| Finding moves, ticket follows | Change | it is off |
| Ticket moves, finding follows | Turn on, after the same question as in the list | it is off |
| | Set up webhook | the site cannot be read |
| | Choose project | no project is set |
| Last ticket | none; the ticket itself is a link | |
| Last problem | Open mapping | a field was refused and one mapping made the ticket |

- A line without a button says what to do and who can do it. A missing right is named, then: "Ask a Jira
  administrator to give this account the right."
- A question mark is only for what is not known. "None", "None yet", a solved problem and what is off have the
  neutral sign.
- Check now is in the header only, so that it is always at the same place. It is not shown for a connection
  that is disconnected.
- The check by itself (R10) is for a login that is old or was never checked, and only for a person who may press
  Check now. A reader's page starts nothing and shows no error.
- The stored result decides, not the opened page: every finished test ends the reason for another one, whoever
  started it. The page reads the stored state before it decides. A test that ends without a stored result (the
  request failed), or that still runs when the person comes back, is not started again within 24 hours.
- When Jira did not answer the last test, the platform already tries again by itself and the page does not.
- An issue type that is stored as a number is Jira's id, not its name. The row stays, without the number, and
  says that the name of the issue type is not known.

## Out of scope

- The end date of the token, and a mapping draft made from a connection's earlier settings: two following
  pull requests.
- Checks nobody makes today (options that are gone, a path through the workflow). They are not hinted at.
- A test ticket.

## Tests

| Scenario | Test |
|---|---|
| 1 to 6, 9, 10 | `TestDescribeConnection`, `ticketing_status_db_test.go`, `ticketing_status_test.go` |
| 1 to 7, 8, 11 on the page | `ticketing-connection-page.test.tsx` |
| R6 | `ticketing-state.test.tsx` |
| 12 | pictures at 390 px |
