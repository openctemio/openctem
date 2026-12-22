# Changes from Jira without a webhook

- Status: Built
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

A person moves a ticket in Jira and the finding should follow. Today that needs a
webhook: a published address, a shared secret and a Jira administrator. A console
on an internal network has none of these, so nothing arrives and nothing says so.
Solved when one switch per connection means that changes arrive, webhook or not,
and the connection says how and when Jira was last read.

## Requirements

- **R1.** One stored switch per connection, "Ticket moves, finding follows". Off:
  neither reading nor a signed message changes anything. On: changes arrive.
- **R2.** On without a working webhook: Jira is read every 2 minutes. While a signed
  message was received within a day: every 15 minutes. It changes back by itself.
- **R3.** Only connections with the switch on and at least one linked ticket are read.
- **R4.** A change read from Jira goes through the same code as a webhook message.
  There is no second set of rules: a ticket never closes a finding.
- **R5.** Each Jira history entry is applied once, whichever way it arrives, with
  several API replicas and after a restart. A ticket's entries are applied in
  Jira's order, and an older one never undoes a newer one.
- **R6.** The place to read from moves only after everything before it is stored.
- **R7.** OpenCTEM knows its own moves and does not apply them; every other move is a
  person's, also when that person uses the connection's own account. One rule for
  findings and tasks, see "Own moves".
- **R8.** Times are Jira's own. No time zone, daylight saving or clock difference
  loses a change, and each round reads the last 15 minutes again, because Jira's
  search can lag.
- **R9.** Jira's wait time is honoured. Repeated failure backs off to one hour and
  keeps the place. After a change of the connection a failing one is asked again
  sooner, but never more often than every 2 minutes. Rounds have a limit on tickets, memory and time. Each connection has its own moment in the interval,
  and a slow site does not delay another.
- **R10.** Only the id and update time of tickets in the projects used for tickets are
  asked for. Status, history and comments are read for linked tickets of this
  connection only. Nothing of another ticket is stored or logged.
- **R11.** The first round starts when the switch is turned on. Older changes, and
  changes made before a person linked the ticket, are not replayed.
- **R12.** The connection shows how changes arrive and when Jira last answered, or one
  sentence with what to do. It never shows a working state when reading fails.
- **R13.** After the upgrade: On where a webhook secret is stored, Off elsewhere.
- **R14.** Saving or replacing a webhook secret, in the console or through the API,
  turns the switch on in the same action, and the answer says so. A signed message
  that arrives while the switch is off is remembered by time only, so the connection
  can say "Jira sends changes, but this is off".

- **R15.** Turning the switch on says that changes made before are not taken over.

### Own moves

- Before OpenCTEM moves a ticket it records the move: ticket, status before, status
  after, time. A path of several steps records each step. The answer completes the
  record; a clear refusal removes it.
- A history entry is ours when its account is the connection's and it fits a recorded
  move that is not used yet, oldest first. Each record is used once.
- A lost answer or a restart leaves an open record. It can still be used for one hour;
  a completed one for a day.
- When in doubt between ours and a person's, a move is applied, and that is harmless:
  - a change that comes from a ticket never sends a move back to the ticket, so there
    is no loop;
  - our move mirrors the finding's own state, so applying it finds the finding already
    there, or is refused because a closed finding never moves from a ticket;
  - an entry older than our own latest move on that ticket is recorded, not applied:
    the finding has decided since. So a late entry cannot take a finding back.

- The finding's history shows every move with the person and the time in Jira. Our
  own moves are shown as OpenCTEM's. A move that does not count says which later
  move counts instead, whose it is and when.

## Acceptance scenarios

1. **Move without a webhook** (R1, R4)
   - Given the switch on, no webhook, and a linked ticket moved to a status that means "fix claimed"
   - When the next round runs
   - Then the finding is "fix claimed" once, not closed, and its timeline names the Jira account
2. **Both ways** (R5): given the webhook and a round deliver the same entry, in either order or at the same time, then it is applied once.
3. **Two replicas** (R5): given two API replicas, then one of them reads a connection at a time.
4. **Restart in the middle** (R5, R6): given the process stops after the first of two moves is stored, when another replica continues, then only the second is applied and the place had not moved.
5. **Order** (R5): given In progress and then Ready for retest between two rounds, then both are applied in that order. Given the webhook delivered only the second, then the first is recorded and not applied, and its assignee and resolution are not lost. A later change of another field hides no move.
6. **Outage** (R6, R9): given Jira is down for three hours, then the first good round applies the moves in order.
7. **Wait time** (R9): given Jira answers 429 with 300 seconds, then no request is sent before that time, also when the connection is saved.
8. **Slow site** (R9): given one site does not answer, then another connection is still read on time.
9. **Many tickets** (R9): given more changed tickets than one round takes, then the next rounds take the rest and none is missed.
10. **Own moves** (R7), each by webhook and by reading
    - Given a person who uses the connection's own token moves a ticket, then it is applied.
    - Given OpenCTEM moves a ticket through three steps, then the finding does not change.
    - Given both move the same ticket within a minute, then ours is never applied, a person's move after ours is applied, and a person's move that ours replaced before it was read is recorded only: ticket and finding agree, and the finding's history shows that person's move, its time, and that ours came later.
    - Given the answer to our move was lost, then its entry is still recognised.
    - Given both directions are on, when a person moves the ticket and then the finding, then both sides settle after one move each.
11. **Late search** (R8): given a ticket that appears in the search 10 minutes after its change, then the change is applied.
12. **Clocks** (R8): given an API clock 40 minutes wrong, or a Jira account in another time zone during a daylight saving change, then no change is missed.
13. **Other tickets** (R10): given an unlinked ticket, or one linked by another organization on the same site and project, then its details are not requested and nothing of it is stored.
14. **Two organizations, one project** (R5, R10): given both link tickets there, then each organization's findings follow only its own tickets.
15. **A project cannot be seen** (R12): given two projects and Jira refuses one, then the other is still read, the refused one keeps its place, and the connection names it.
16. **Login refused** (R12): given 401, then the state is a problem with "login refused", also when Jira answers an unknown account with an empty list. Given no token, or one that cannot be read, then the state says so and asks for the token again. Given a connection that cannot be opened, then the state is "not connected".
17. **Old change** (R11): given a ticket already Done before it was linked, then the finding does not change.
18. **Webhook goes silent** (R2): given the last signed message is a day old, or the secret was replaced or removed, then the interval is 2 minutes again.
19. **Off** (R1): given the switch off, then a signed message gets 200 and changes nothing, its time is shown on the connection, and Jira is not read (R14).
20. **Upgrade** (R13): given one connection with a secret and one without, then On and Off, and no other stored row changed.
21. **Comments** (R4, R10): given comment import on, then a public comment of a linked ticket is copied once; given it off, then comments are not requested.
22. **New secret** (R14): given the switch off, when a secret is saved or replaced, then the switch is on, the answer says so and it is in the audit log.
23. **Access** (R1): given a member without `integrations:manage`, then 403; given another organization's connection, then 404; both for reading and changing.

## Permissions and isolation

- Who may do it: `integrations:manage`; turning the switch also needs a recent sign-in.
- Data scope: the state holds no finding data. Timeline entries follow the finding's scope.
- Another organization: 404. The switch, place, lease, handled entries and links are keyed by organization and connection.
- What could be abused, and what stops it:
  - moving a ticket to change a finding: the inbound rules allow a claim, a start or a request, never a close;
  - reading tickets of other teams: R10;
  - a hostile answer from the site: size, page and time limits; text is cleaned as for the webhook; error texts from Jira are never shown;
  - reaching an internal address: the same outbound guard as every Jira call;
  - an organization that is suspended is not read.
- Audit: turning the switch on or off (`integration.updated`, who and which connection).

## Data

- Migration, additive: `ticketing_sync_settings` (the switch), `jira_change_reads` (place per project, lease, last success, problem), `jira_change_entries` (handled entry ids), `jira_own_moves` (moves OpenCTEM made). One row is added for each Jira connection with a webhook secret. No existing row changes. Down drops the tables.
- Size: one row per connection; one row per status, assignee or resolution change of a linked ticket, removed after 30 days.
- Load on Jira: a round without changes is 3 requests, however many tickets are linked. 100 connections with 1,000 linked tickets each: 9,000 requests an hour together, 90 for each connection (1,200 and 12 while webhooks work). Changed tickets add at most one request per 100 found and two per 100 linked ones, and one per ticket when comments are imported.

## Interface

- `GET` and `PUT /api/v1/integrations/{id}/ticket-sync`: `finding_follows_ticket`, and read-only `changes_from_jira`.
- A section "Changes from Jira" under the list of connections: one row for each Jira
  connection with its name, the switch and one sentence, for example "Every 2 minutes.
  Jira last answered 1 minute ago." The sentence is never cut, on a phone either. The
  interval is not a setting.

## Out of scope

- Applying changes older than the switch; a list of tickets whose status differs.
- Deleted tickets: the daily check finds them.
- The other switches of the connection.

## Open questions

| Question | Answer |
|---|---|
| A person's own token is used for the connection | Their moves count (R7). The how-to recommends a separate account, for a readable history. |
| Replacing a secret turns on a switch somebody turned off | Yes, and the dialog says so. A webhook that is ignored without a word is worse. |

## Tests

`jira` is `internal/app/jira`, `store` is `internal/infra/postgres`, `routes` is
`internal/infra/http/routes`.

| Requirement | Test |
|---|---|
| R1 | jira `TestChanges_SwitchOff`; routes `TestTicketSync_SwitchAuthzAndTenant_DB`, `TestTicketSync_WebhookSecretAndIgnoredMessage_DB` |
| R2 | store `TestJiraChanges_WebhookMessagesAndInterval_DB`; jira `TestChanges_QuietRoundIsThreeRequests` |
| R3 | store `TestJiraChanges_OnlyDueConnectionsAreClaimed_DB`, `TestJiraChanges_EpicOfACampaignCounts_DB` |
| R4 | jira `TestChanges_MoveWithoutAWebhook`, `TestChanges_ReadingNeverClosesAFinding`, `TestChanges_EntryAsItWas`, `TestChanges_Comments` |
| R5 | jira `TestChanges_BothWaysApplyOnce`, `TestChanges_OrderIsKept`, `TestChanges_AnOlderMoveNeverUndoesANewerOne`, `TestChanges_AFieldChangeDoesNotHideAMove`, `TestChanges_LateWebhookMessage`; store `TestJiraChanges_ManyReplicasClaimOnce_DB`, `TestJiraChanges_LostLeaseStoresNothing_DB`, `TestJiraChanges_LockIsPerTicket_DB` |
| R6 | jira `TestChanges_RestartInTheMiddle`, `TestChanges_OutageThenAllInOrder`, `TestChanges_AFailureKeepsThePlaceAndTheOthersGoOn` |
| R7 | jira `TestChanges_PersonWithTheConnectionsOwnToken`, `TestChanges_OurOwnMoveIsNotApplied`, `TestChanges_ARecordedMoveIsUsedOnce`, `TestChanges_ARefusedMoveLeavesNoRecord`, `TestChanges_OurThreeStepPathChangesNothing`, `TestChanges_PlatformAndPersonWithinAMinute`, `TestChanges_NoPingPong`; store `TestJiraChanges_OwnMoves_DB` |
| R8 | jira `TestChanges_SearchLag`, `TestChanges_ClockDifference`; `internal/infra/jira` `TestChangedIssues_AsksOnlyIdAndTimeWithARelativeWindow`, `TestIssueHistories_Bulk` |
| R9 | store `TestJiraChanges_WritesToTheConnectionKeepTheInterval_DB`; jira `TestChanges_WaitTimeIsHonoured`, `TestChanges_ManyTicketsNoneMissed`, `TestChanges_TooManyAtOnceIsAProblem`, `TestChanges_ConnectionsAreSpread`; `internal/infra/controller` `TestJiraChangeReads_ASlowSiteDelaysNobody`, `TestJiraChangeReads_BoundedAndGated`; `internal/infra/jira` `TestRetryAfter` |
| R10 | jira `TestChanges_OtherTicketsAreNotRead`, `TestChanges_TwoOrganizationsOneProject`, `TestChanges_WebhookOfAnUnlinkedTicketStoresNothing`; store `TestJiraChanges_Isolation_DB` |
| R11 | jira `TestChanges_OldChangesAreNotTakenOver` |
| R12 | jira `TestDescribeChanges`, `TestChanges_ProblemsAreNamed`, `TestChanges_OneProjectCannotBeSeen`; web `jira-changes-line.test.tsx` |
| R13 | store `TestJiraChangesMigration_Upgrade_DB` |
| R14 | routes `TestTicketSync_WebhookSecretAndIgnoredMessage_DB` |
| R15 | web `jira-changes-line.test.tsx` |
