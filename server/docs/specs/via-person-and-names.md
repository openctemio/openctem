# The person behind a built-in AI agent, under the name of that time

- Status: Proposed
- Design: docs/architecture/via-label.md

## Problem

A change by an application that a person connected names that person. A change by a built-in AI agent names only the
agent, also when a person gave it the work. And a person is always shown under today's name, so a rename rewrites who
did something years ago. It is solved when a line of the history says who gave the agent its work, or that it ran by
itself and who answers for it, under the names of that day, and when deleting an account removes every one of its names
at once.

## Requirements

- **R1.** A person gave the work: "Le Ha, via Pentest". The label holds that person.
- **R2.** Nobody gave it (a schedule, an event, a rule): the agent comes first, "Pentest, ran by itself". A click tells
  who is responsible. The line never reads as if that person had pressed
  anything. Creating a rule is not giving work.
- **R3.** The responsible person is the one recorded with the run, not worked out again. When a team answers for the
  agent, the click shows the team and the label holds no person.
- **R4.** The person who gave an agent its work does not approve what that agent requests: a status, a severity, a
  group. The refusal says why and who can approve instead.
- **R5.** The responsible person of work that ran by itself may approve, as before.
- **R6.** The owner who is the organization's only active member may approve it alone as they do their own request: a
  reason, a code, a visible mark. What an AI *application* proposes stays refused there.
- **R7.** A person is shown under the name that was valid when the entry was written: on the entry itself and on its
  label. A rename made before this ships was never recorded, so those entries show today's name, and after the first
  recorded rename the name that one replaced. Nothing is guessed.
- **R8.** Erasing an account, by the person or by the organization, removes the former names in the same transaction: both
  happen or neither. There is no moment in which the account is gone and a name still shows, and nothing to clear
  later. The agent's part stays. Leaving an organization is not erasure: its history keeps the names of that time.
- **R9.** An application cannot ask a person for access under the name of a member or of an AI agent of the
  organization it is about to enter. Names are compared as a reader sees them (case, spaces, look-alike letters). The
  organization's own registrations are not concerned.
- **R10.** One "via" at most: when an application started an agent, the line names the person and the agent.

## Data

- `via_labels.automatic boolean NOT NULL DEFAULT false`, part of the fingerprint. API: `via.automatic`.
- `user_former_names (user_id, name, valid_until)`: a trigger on `users` keeps the old name when a name changes, so the
  table is filled only by a rename. The name at a moment is the first former name whose `valid_until` is later, else
  today's. The key to `users` cascades. When `erased_at` is set the trigger removes the person's rows instead of adding
  one, so no caller can forget it.
- One lookup for a page, not for an entry: the reader collects the people of the page and reads their former names in one
  query. To measure before it lands: 200 entries of 50 people.
- The table is in every database guard and in the lists for erasing a person and deleting an organization. Deleting an
  organization leaves it alone: a person belongs to no single one.
- Not chosen: the name on every row. It would add a write to the busiest table and leave up to hundreds of thousands
  of rows to clear when a person is erased.
- The audit log keeps ids only, as today: its entries are chained and could not be cleared.

## Permissions and organizations

- No new permission and no new list. Labels are read as before: with the viewer, inside the organization, and not by a
  campaign's client.
- `user_former_names` belongs to no organization. It is never read alone, only for an entry the viewer may open and
  for that entry's moment. No endpoint lists the names of a person, no log line carries one, and an export or an answer
  to an outside AI holds a name only where it holds the person's name today.
- R4 reads the label of the stored request, which the server wrote; no request field can change it. A request without a
  readable label is not approved.
- The names offered in the refusal of R4 are members who hold the approve permission and may open that finding.
- R9 answers the person who is connecting, who sees the members and agents anyway. The application gets the same
  refusal as for a reserved name, without the reason, so it cannot try names out.

## Scenarios

| # | Given, when, then | Test |
|---|---|---|
| R1 | an agent run a person started writes an entry: the label holds the person, `automatic` false | `TestViaPerson_GivenWork` |
| R2, R5 | the same agent on a schedule: `automatic` true; both kinds never share a label | `TestViaPerson_RanByItself` |
| R3 | a team answers for the agent: no person on the label | `TestViaPerson_TeamAnswers` |
| R4 | the giver approves the agent's request, single and group: refused, the finding stays; another member: approved | `TestApprovalByGiver_Refused_DB`, `..._Group_DB` |
| R4 | the same for a severity | `TestApprovalByGiver_Severity_DB` |
| R5 | the responsible person approves what ran by itself | `TestApprovalByResponsible_DB` |
| R6 | the sole owner: refused on the ordinary path, approved with reason and code, marked | `TestApprovalByGiver_SoleOwner_DB` |
| R7 | two renames, entries before, between and after: each its own name, entry and label alike | `TestNameOfTheTime_Rename` |
| R7 | 200 entries of 50 renamed people: right names, one lookup for a page | `TestNameOfTheTime_OneLookupForAPage` |
| R8 | erased in either way: no former name kept or shown | `TestNameOfTheTime_Erased` |
| R8 | either erasure fails halfway: account and former names as before | `TestNameOfTheTime_ErasureFails` |
| R8 | the person leaves the organization: the history keeps the name of that time | `TestNameOfTheTime_MemberLeft` |
| R8 | exports, logs and tool answers hold no former name they did not show before | with the code: the guards of each |
| R9 | an application named like a member or agent, also with look-alike letters: refused at approval, nothing granted; another organization's member: not refused | `TestApprove_MemberNameRefused_DB` |
| R2, R10 | the line and its hint, light and dark, 1440 and 390 | `via-line.test.tsx`, `79-finding-ai-contributions.spec.ts` |

## Next step

A press on "ran by itself" also names the automation that started the agent and links to it, only for a person who may
open automations. Others read "started by an automation". The server decides this, so the name is not in an answer to
somebody who may not see it.

Before a decision the server says that the viewer gave the work. The band then reads "You gave the AI agent this work, so
another approver must decide." and shows that person no Approve button. Until then the refusal comes after the press.

## Out of scope

The list of everybody who took part in a finding, and the same line in the approvals list, My Work, tasks and scans.
They follow. The band on the finding has it.
