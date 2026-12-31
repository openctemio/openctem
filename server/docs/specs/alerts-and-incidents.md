# Alerts and incidents of an installation

- Status: Agreed
- Design: none. Related: [platform settings](../rfcs/RFC-079-console-platform-settings.md),
  [audit hash chain](../architecture/audit-hash-chain.md), [extensions](../development/extensions.md)

## Problem

A platform administrator must hear about a serious fault or attack without looking at a page all day. Alerts can go by
e-mail and to one webhook. Nothing shows whether they arrive, every alert is a loose message, and nobody can see who is
working on it. Solved when an administrator can set where alerts go, knows that they arrive, gets one message for each
cause, and sees which checks could not run.

Words: a **rule** is a fixed check. An **incident** is one cause that a rule found. A **destination** is a place that
receives alerts.

## Requirements

Destinations:

- **R1.** The Alerts page lists every destination with its state, the last real message and the last test. When no
  destination works, the console says "Alerts reach nobody": in "Needs attention" on Overview, as each destination's
  state on the Alerts page, and as a mark in the header of every other page that leads there.
- **R2.** "Send test" uses the same path, size and signature as a real alert. The result is in words: name not found,
  refused, certificate, too slow, limited, answered. The receiver's own text is never shown.
- **R3.** After an answer the page asks "Did you see the test message?". Until a yes the state is "not confirmed"; a no
  counts as broken. A new address asks again. E-mail says "accepted by the mail server", never "delivered".
- **R4.** An installation can have several destinations: all active administrators by e-mail, typed e-mail addresses,
  chat, signed webhook. Addresses and secrets can be written and never read; answers hold the host name only. The
  existing webhook becomes the first entry.
- **R5.** A small table says which kinds go where, from which level. The kind "Safety of the system" goes to every
  destination and cannot be changed. It holds the five safety alerts and everything about an administrator. A kind
  without a destination cannot be saved.
- **R6.** Three failures in a row, or one hour without success, make a destination broken. Its alerts then go to the
  others. The alert about it never goes through itself, is sent at most once an hour and opens no further incident.
- **R7.** A message holds the kind, level, time with zone, a fixed id and a link. It never holds a person, a network
  address or an organization, because a chat room may have guests.
- **R8.** A destination gets at most 20 warnings and 10 critical messages an hour, then one message with the number of
  the rest.
- **R9.** Removing a destination, changing its address or switching alerts off is announced through the old destination
  first. With two or more active platform owners it needs the approval of another one. With one owner it goes ahead, is a
  critical audit entry, and the console keeps saying so (R1) until a destination works.
- **R10.** The monitor of the installation kit uses the same destinations. It fetches them every 5 minutes with a command
  in the API container and keeps the last good copy in a file only root can read, so it can send while the platform is
  down. The page shows its last fetch. After a change it uses the old and the new ones for 24 hours. Addresses already
  set in the kit stay in use.

Incidents:

- **R11.** There is one open incident for each rule and subject. A new sign joins it. The level only rises while it is
  open. Levels are critical, warning and information.
- **R12.** Critical is sent at once. Warnings are gathered for up to 15 minutes. "Sent" is stored only after the
  destination accepted the message; a failure is tried again with growing pauses for 24 hours.
- **R13.** Nobody took it: critical is repeated after 1 hour, 4 hours, then daily, a warning daily. A restart or another
  replica repeats nothing.
- **R14.** A fault that is gone for 30 minutes closes by itself and sends "back to normal". Within 24 hours it opens again
  as the same incident. An attack is closed only by a person.
- **R15.** An administrator can take an incident, hand it over and close it. Taking stops reminders for 24 hours; they
  start again when nothing happens or the person loses the role.
- **R16.** "This was expected" covers one rule and one subject, needs a reason and an end within 30 days, and ends early
  at five times the value of that moment. The five safety alerts cannot be marked.
- **R17.** Quiet hours and working days hold back warnings. A maintenance window has an end and holds back faults only.
  What is still wrong at its end is sent at once. Critical attacks and a broken audit log are always sent.
- **R18.** The first line of the page says how many checks run and which could not. A check that gave no result three
  times in a row is "could not check", one that was never configured is "not set up". Neither is shown as fine.
- **R19.** A sign about one organization's people or data goes to that organization's owners. The platform's page shows the
  kind, the time and whether they were told.
- **R20.** After a restore, incidents from before are marked and not sent again. An installation that starts at another
  address sends nothing until an administrator says that it is not a copy.
- **R21.** A weekly message says that the checks still run.

Rules in every build:

- **R22.** Six safety alerts, always on:

  | Alert | Opens |
  |---|---|
  | A service stopped | The API, database, Redis, web app or gateway does not answer for 2 minutes |
  | Disk | The limits of the system status page |
  | Backup | A run failed, the newest is too old, or the state cannot be read any more |
  | Audit log | The chain is broken, or changes are made and no entry is written |
  | Alerts | Alerts are switched off, or a destination is broken |
  | Background job | A job finished no run on any replica for 3 times its interval, at least 15 minutes, or its stored times lie in the future |

  The check for background jobs runs on every replica and needs no lease itself: what stops the jobs must not stop it.

- **R23.** One alert for guessed passwords: 50 wrong passwords in 5 minutes in the installation, or 5 in 15 minutes on one
  administrator. Accounts that do not exist count too and are kept only as a keyed hash. The limits are settings with a
  floor.
- **R24.** The notices sent today (certificates, feeds, sign-up bursts, administrator changes and the others) keep their
  meaning and become incidents.
- **R25.** When the database does not answer, each replica sends one message with the destinations it holds in memory.
  The documentation has a small script for a second machine that asks `/ready` every minute, for the case that the whole
  server is off.

Audit log and extensions:

- **R26.** Every kind of event, filter, export and check of the audit log stays in the default build. A test compares them
  with the list of the release before.
- **R27.** Each person sees their own sign-ins of the last 90 days. The administrators' log gets the same export as an
  organization's log.
- **R28.** The sentence in [extensions](../development/extensions.md) becomes: "The default build's sign-in, SSO, MFA,
  audit log and safety alerts are never removed, limited or put behind a grant. An extension may add further kinds of
  records and alerts."
- **R29.** Neutral extension points, each with a default that does nothing and landing with its first user: register kinds
  of records and write them; observe reads and refused requests in batches; register rules that open incidents; read an
  organization's audit log from a position; ask the platform's AI connection for one bounded answer; read incidents and
  attach a text; a place on the incident and audit log pages.
- **R30.** What an extension adds this way is stored in core tables. A build without it still lists, searches and exports
  the rows with their stored text, and a hold that an extension set still stops deletion.
- **R31.** An extension can add rules and records. It cannot remove, change or delay a rule of the default build, its
  level, its destinations or its reminders.

Personal data in the audit log:

- **R32.** In a new entry the name and e-mail address of a person stand outside the hashed text, also in the message, the
  object's name and the changes. The hash covers a fingerprint of them made with a random salt that is kept beside them. A
  changed name is found; once value and salt are erased, the entry still verifies and nothing leads back to the person.
- **R33.** A legal hold comes before an erasure. The erasure waits and is not lost.
- **R34.** Existing entries are not rewritten. Entries of hash version 2 hold names inside the hashed text and stay as
  they are until their retention ends. Entries of version 1 do not hash the message, but the database refuses every
  change to them; an erase function for them would weaken that refusal and needs a specification of its own first.

## Acceptance scenarios

1. **First visit** (R1): given no webhook and no mail server, when an administrator opens the console, then Overview
   lists "Alerts reach nobody" and leads to the page.
2. **Receiver answers but drops** (R2, R3): given a webhook that answers 200, when the test is sent and "No" is chosen,
   then the destination is broken.
3. **Channel deleted** (R6): given three destinations, when one answers 404 three times, then it is broken, the next
   critical alert reaches the two others, and there is one incident about it.
4. **All broken** (R1, R6): then the console says so (R1) and no message loops.
5. **Secrets** (R4): then no answer, log line or audit entry holds an address or secret.
6. **Internal address** (R4): given private addresses are not allowed, when one is saved, also behind a redirect, then it
   is refused.
7. **Kind without destination** (R5): then 422 and nothing is stored.
8. **Switching off, two owners** (R9): then the answer is 428 and the old destination is told; after approval it works
   once.
9. **Switching off, one owner** (R9): then it works, is a critical audit entry, and the console keeps saying so.
10. **Platform down** (R10): given the API is stopped, when the host monitor finds it, then the message reaches the
    destination set in the console.
11. **Same cause again** (R11, R13): given an open incident, when the API restarts, then no second message is sent.
12. **Mail refused** (R12): then the incident is not marked as sent and is tried again.
13. **Storm** (R8): given 200 warnings and one critical in an hour, then 20 warnings, one count and the critical arrive.
14. **Maintenance** (R17): given a window until 23:30, when a service restarts and the audit chain breaks at 22:00, then
    only the second is sent.
15. **Backup state unreadable** (R18, R22): then the page says so, and an incident opens if it was readable before.
16. **Guessing** (R23): given 60 wrong passwords in 4 minutes, 20 of them on unknown accounts, then one incident opens and
    its message names nobody.
17. **Three replicas** (R11): then one signal gives one message.
18. **Database stopped** (R25): then each replica sends at most one message within 3 minutes.
19. **Copy of the installation** (R20): then nothing is sent until an administrator answers.
20. **Unknown kind** (R30): given a row of a kind this build does not know, then list, search and export work.
21. **Refusals**: a read-only administrator gets 403 on every change; an organization's token gets 401 on every route.
22. **No names in messages** (R7): given an incident about one person, then the message holds no name, address or
    organization, and the page does for a reader who may see them.
23. **Fault that ends** (R14): given a stopped service that answers again, then after 30 minutes one "back to normal" is
    sent; an attack stays open.
24. **The person who took it loses the role** (R15): then the reminders start again.
25. **"Expected" and a rising value** (R16): given a mark until Friday, when the value is five times as high, then it is
    sent; marking a safety alert answers 422.
26. **Sign inside an organization** (R19): then its owners are told, the platform's page shows the kind only, and another
    organization sees nothing.
27. **Quiet week** (R21): then one message says that the checks run.
28. **Notices of today** (R24): given a certificate that ends in 10 days, then it is still announced, as an incident.
29. **Upgrade** (R26): given a year of entries, then every kind, filter and export works and no row changed.
30. **Own sign-ins** (R27): then a person sees their own; asking for another person's answers 403.
31. **Default build** (R28, R29): then it starts with no extension, every point does nothing, and the page shows no locked
    item.
32. **Extension rule** (R31): given an extension that names a rule of the default build, then the server refuses it at
    start.

33. **Erased person** (R32): given an entry that names a person, when their name and salt are erased, then the chain
    verifies and no column holds the name. Given the name was changed instead, then the check finds the entry.
34. **Erasure under a hold** (R33): then nothing is erased until the hold ends, then it is.
35. **Upgrade of the audit log** (R34): given entries of versions 1 and 2, then no stored entry or hash changes.
36. **A job that stopped** (R22): given a job with an interval of 5 minutes whose lease lies 7 hours in the future, then
    the alert opens within 15 minutes and names the job, also when every other job is stopped for the same reason.

## Permissions and isolation

- Who: reading destinations needs `platform.settings.read`, changing them `platform.settings.general.write` with a fresh
  code and a reason, as today. New: `platform.incidents.read` for every administrator role, `platform.incidents.write` to
  take, hand over, mark and close.
- Data scope: console only. An administrator who may not see people reads "one account".
- Another organization: owners see only signs of their own organization.
- What could be abused, and what stops it:
  - A taken-over administrator session silences alerts: R9, R5, R16. It adds a destination to read along: the others are
    told, and messages hold no names (R7).
  - A sender of requests floods the page to hide one incident: R8, R11; critical alerts have their own limit.
  - A web address is used to reach the internal network: the guarded client that notifications use today.
  - Root on the host can read the stored destinations. It can read the server's keys too.
- Audit: a critical entry for each change of a destination or limit; an entry for each step of an incident.

## Data

- Migration: new tables for destinations, incidents, their steps and deliveries, and check results. The webhook setting is
  copied to the first destination and stays readable for one release, so going back works. No large table is rewritten.
- Existing data: unchanged.
- Size: closed incidents are kept 400 days. At 100 a day that is 40,000 rows. Password counters live in Redis for one hour.

## Interface

- Console, Settings > Alerts: destinations, "What goes where", quiet hours, checks. Monitoring > Incidents: Open, Done.
- `GET/POST /api/v1/admin/alert-destinations`, `PUT/DELETE .../{id}`, `POST .../{id}/test`, `POST .../{id}/seen`;
  `GET /api/v1/admin/incidents`, `GET .../{id}`, `POST .../{id}/take`, `/hand-over`, `/expected`, `/close`.
- `bootstrap-admin alert-destinations` for the host monitor.
- Defaults: e-mail to all active administrators; quiet hours off; every rule on. The approval in R9 is the only new rule
  that can stop a person, and only when two owners exist.

## Pull requests

| # | What | Requirements |
|---|---|---|
| 1 | The Alerts page shows e-mail and the webhook with state, last result, test and "Did you see it?", and the notice. No migration | R1 to R3 for these two |
| 2 | Several destinations, chat, what goes where | R4 to R8 |
| 3 | Announcement and approval before alerts go silent | R9 |
| 4 | Host monitor uses the same destinations (command here, use in the kit) | R10 |
| 5 | Incident tables, sending, reminders; today's notices become incidents | R11 to R14, R19, R20, R24 |
| 6 | The six safety alerts and the state of the checks | R18, R21, R22 |
| 7 | Incidents page | R15, R18 |
| 8 | Quiet hours, maintenance, "expected" | R16, R17 |
| 9 | Alert for guessed passwords | R23 |
| 10 | Message without a database, guide for a second machine | R25 |
| 11 | Own sign-ins, export of the administrators' log, the sentence and its test | R26 to R28 |
| 12 | Extension points, each with its first user | R29 to R31 |
| 13 | Names outside the hashed text of new audit entries (hash version 3, a migration that rewrites no row) | R32 to R34 |

Number 1 is useful alone: an administrator can set up alerts, see that they arrive, and is told when nobody is reached.
It keeps the state of the two destinations in one platform setting; number 2 moves it to the table. Numbers 1 to 5, 9, 11
and 12 need a security review.

## Out of scope

- Blocking addresses or accounts by itself.
- Storing the application log, or replacing a log analysis system.
- Counting read e-mail or reading bounces.

## Open questions

| Question | Answer |
|---|---|
| Are destinations an installation setting or a console setting? | Console. The kit fetches them |
| Can the safety alerts be switched off one by one? | No. Only alerts as a whole, under R9 |
| Is the alert for guessed passwords in the default build? | Yes, in the simple form of R23 |
| Is a second destination required? | No. The page advises it |

## Tests

Planned names; each is written before its code.

| Requirement | Test |
|---|---|
| R1 to R3 | `internal/app/platformalert`: `TestDelivery_StateAndLastResult`, `TestSendTest_OutcomeInWords`, `TestSeen_NoMeansBroken`, `TestDelivery_PanicIsAFailure`, `TestSendTest_IsAudited`; console: `alert-destinations.test.tsx` (notice, header mark, Overview item, question) |
| R4 | `TestDestinations_NeverReadBack_DB`, `TestDestinations_WebhookMovedOnce_DB`, `TestDestinations_GuardedAddress` |
| R5, R6, R8 | `TestRouting_SafetyGoesEverywhere`, `TestRouting_EmptyKindRefused`, `TestBroken_NeverThroughItself`, `TestLimit_CountsTheRest` |
| R7 | `TestMessages_HoldNoNames` (every rule) |
| R9 | `TestSilencing_TwoOwners_DB`, `TestSilencing_OneOwner_DB`, `TestSilencing_OldDestinationFirst` |
| R10 | `internal/tools/bootstrapadmin`: `TestAlertDestinationsCommand`; kit: a test with the API stopped |
| R11 to R14 | `internal/app/incident`: `TestOnePerCause_DB`, `TestSentOnlyAfterAccepted_DB`, `TestReminders_SurviveRestart_DB`, `TestBackToNormal` |
| R15 to R17 | `TestTake_RoleLost_DB`, `TestExpected_EndsEarly`, `TestMaintenance_OnlyFaults` |
| R18, R21, R22 | `TestChecks_UnreadableIsNotFine`, `TestWeeklyMessage`, `TestSafetyAlerts` (one case for each row) |
| R19, R20 | `TestOwnersOnly_DB`, `TestRestored_NotSentAgain_DB`, `TestCopy_SendsNothing_DB` |
| R23 | `TestGuessing_UnknownAccountsCount`, `TestGuessing_Administrator` |
| R24 | `TestExistingNotices_StillSent` (one case for each notice) |
| R25 | `TestDatabaseDown_OneMessagePerReplica` |
| R26 | `TestAuditSurface_NothingRemoved` (kinds, filters, routes against a golden list) |
| R27 | `TestOwnSignIns_OnlyOwn_DB`, `TestAdminAuditExport_DB` |
| R28 | none: wording |
| R29 to R31 | `pkg/extension/extensiontest`: contract tests with the example extension; `TestUnknownKind_ListSearchExport_DB`, `TestHold_WithoutExtension_DB`, `TestExtension_CannotTouchDefaultRules` |
| R32 to R34 | `TestAuditNames_ErasedStillVerifies_DB`, `TestAuditNames_ChangedIsFound_DB`, `TestAuditNames_HoldWins_DB`, `TestAuditNames_OldRowsUntouched_DB` |
