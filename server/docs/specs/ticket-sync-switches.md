# Switches of a ticketing connection mean what they say

- Status: Draft
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

An administrator turns "Two-way status sync" off and tickets of a project with a
published field mapping still move. "Post verification results as comments" in a
mapping changes nothing: the comments follow the other switch. Solved when each
switch shows what really happens and turning it off stops it, and when the
upgrade itself starts and stops nothing.

## Requirements

- **R1.** "Finding moves, ticket follows" is one stored switch per connection. Off:
  no status move of a finding's ticket and no comment about such a move leaves, with
  or without a field mapping. On: the published mapping of the project decides.
- **R2.** A project without a published mapping has its own stored value, "also without
  a mapping". It counts only while the first switch is on.
  The screen does not offer it as a second switch. A connection from before where
  the two differ shows one line, "Projects without a mapping: tickets stay where they
  are", with one press to make it the same everywhere. A person who turns the first
  switch on or off sets both.
- **R3.** "Post check results as comments" is one stored switch per connection. Off:
  no comment about a retest, a scan result or a finding closed because its asset left
  the scope. On: they are sent. The note about a finding that left the scope also
  needs the first switch.
- **R4.** After the upgrade the same finding changes give the same calls to Jira as
  before, for every stored connection.
- **R5.** A new connection starts with all of them off.
- **R6.** The earlier setting `ticketing.sync_enabled` is no longer read. A request that
  would change it is refused with the new place, so it is never ignored without a word.
- **R7.** Replacing the ticket route table follows the organization's rule for
  sensitive actions, like changing the same routing on the connection: a recent
  sign-in when the organization asks for it, and never an API key.

## What happens today, and what is stored

| Connection | Moves, mapped project | Moves, other projects | Comments | Stored: follows / also without a mapping / comments |
|---|---|---|---|---|
| Old switch on, no published mapping | none exists | yes | yes | on / on / on |
| Old switch on, published mapping | yes | yes | yes | on / on / on |
| Old switch off or never saved, published mapping | yes | no | no | on / off / off |
| Old switch off or never saved, no published mapping | none exists | no | no | off / off / off, no row |

- Only mappings of findings count. A mapping that only logs still only logs.
- The comment choice inside a mapping was never read, so it is not used as the
  stored value. It leaves the mapping editor; imported files may still carry it.

## Acceptance scenarios

1. **Upgrade changes nothing** (R4): for each combination of old switch on, off or
   never saved; no mapping, a draft, a published, a log-only or a task mapping; the
   mapping's comment choice on or off; a mapped and an unmapped project. Given the
   connection as stored before, when a finding moves, a retest ends or a finding is
   closed because its asset left the scope, then the calls to Jira are the recorded ones.
2. **Off means off** (R1): given a published mapping, when the switch is off and a finding
   moves, then Jira gets no call.
3. **On, mapped** (R1): then the mapping's status list decides.
4. **On, not mapped** (R2): then the ticket moves only with "also without a mapping".
   - Given the two values are the same, then the screen shows one switch and no line.
   - Given they differ, when "Same everywhere" is pressed, then both are on and the line is gone.
5. **Comments** (R3): given comments off and moves on, when a retest ends, then no
   comment is sent; given comments on and moves off, then it is sent.
6. **First mapping published while off** (R1): then no ticket moves until a person turns
   the switch on, and the page says that it is off.
7. **Old setting** (R6): given a request that changes `sync_enabled`, then 400 naming the new
   address and nothing is stored; given one that carries the stored value, then it is saved.
8. **One value at a time** (R1): given a request with one field, then the others stay,
   also the switch for changes from Jira.
9. **Access**: without `integrations:manage` 403; without the sign-in the organization asks for 403; a
   connection of another organization 404, and its values do not change.
10. **Route table** (R7): given an organization that asks for a recent sign-in on sensitive
    actions and a session without one, then 403 and nothing is stored; given an API key, then 403.

## Permissions and isolation

- Who may do it: `integrations:manage` and the organization's rule for sensitive actions.
- Data scope: none, these are settings of a connection.
- Another organization: 404; every read and write is by organization and connection.
- What could be abused, and what stops it: turning a switch on sends finding states and
  comments to Jira, so it is a sensitive action and is audited; the outbound rules for
  content still apply. A value that cannot be read stops the write and is retried, it
  is never taken as on.
- Audit: `integration.updated` with the values before and after.

## Data

- Migration: three columns on `ticketing_sync_settings`, all off, and one insert or
  update for connections with the old switch on or a published finding mapping. The
  connections, mappings and links are not changed.
- Size: one row per connection.

## Interface

- `GET` and `PUT /api/v1/integrations/{id}/ticket-sync`: `ticket_follows_finding`,
  `ticket_follows_unmapped`, `check_result_comments`, beside `finding_follows_ticket`.

## Out of scope

- Tickets of remediation tasks and campaign epics: they keep moving as today.
- The switch for changes from Jira.

## Tests

| Requirement | Test |
|---|---|
| R4 | `tests/integration` `TestTicketSyncSwitches_UpgradeChangesNothing` |
| R1, R2, R3 | `tests/integration` `TestTicketSyncSwitches_EachDoesWhatItSays`, `TestTicketSyncSwitches_Store` |
| R1, R3 | `internal/app/jira` `TestOutbound_UnreadableSwitchesSendNothingAndRetry` |
| R5, access | `internal/infra/http/routes` `TestTicketSync_OutboundSwitches_DB` |
| R6 | `internal/app/jira` `TestCheckSyncSwitchMoved` |
| R7 | `internal/infra/http/routes` `TestTicketRoutes_SaveGate`, `TestTicketRoutes_SaveNeedsRecentSignIn` |

The web tests are added with the screens.
